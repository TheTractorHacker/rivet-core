<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Todo;

use PHPUnit\Framework\TestCase;
use RivetCore\Contracts\ClockInterface;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\ScratchDb;
use RivetCore\Todo\Migration\Migration0063TodoItems;
use RivetCore\Todo\Migration\Migration0065TodoBoard;
use RivetCore\Todo\TodoLimitReached;
use RivetCore\Todo\TodoNotFound;
use RivetCore\Todo\TodoRules;
use RivetCore\Todo\TodoService;

/** The service against a real MariaDB/MySQL: isolation between owners, caps, due dates, soft delete, ordering. */
final class TodoServiceTest extends TestCase
{
    private MysqliDatabase $db;
    private ClockInterface $clock;
    private TodoService $svc;

    protected function setUp(): void
    {
        $m = ScratchDb::connect();
        if ($m === null) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME not set (scratch DB required).');
        }
        $this->db = new MysqliDatabase($m);
        $this->db->execute('DROP TABLE IF EXISTS todo_items');
        (new Migration0063TodoItems())->up($this->db);
        (new Migration0065TodoBoard())->up($this->db);
        // 2026-12-14 12:00 UTC, moves one second per read so created_at order is deterministic.
        $this->clock = new class () implements ClockInterface {
            private int $t = 1797249600;

            public function now(): \DateTimeImmutable
            {
                return new \DateTimeImmutable('@' . $this->t++);
            }
        };
        $this->svc = new TodoService($this->db, $this->clock);
    }

    /** @return list<string> */
    private function titles(array $items): array
    {
        return array_map(static fn ($i): string => $i->title, $items);
    }

    public function testAddReadBack(): void
    {
        $i = $this->svc->add(1, '  Renew cert ', 'tomorrow', true, 'wildcard one');
        $this->assertSame('Renew cert', $i->title);
        $this->assertSame('2026-12-15', $i->dueDate);
        $this->assertSame('upcoming', $i->dueState);
        $this->assertTrue($i->starred);
        $this->assertSame('wildcard one', $i->notes);
        $this->assertFalse($i->isDone());
        $this->assertSame($i->toArray(), $this->svc->get(1, $i->id)->toArray());
    }

    public function testIsolationMatrixBetweenTwoOwners(): void
    {
        $a = $this->svc->add(1, 'A item', 'today');
        $b = $this->svc->add(2, 'B item');
        $this->assertSame(['A item'], $this->titles($this->svc->open(1)));
        $this->assertSame(['B item'], $this->titles($this->svc->open(2)));
        $this->assertSame(1, $this->svc->openCount(1));

        $attempts = [
            'get' => fn () => $this->svc->get(2, $a->id),
            'update' => fn () => $this->svc->update(2, $a->id, ['title' => 'pwned']),
            'star' => fn () => $this->svc->setStarred(2, $a->id, true),
            'complete' => fn () => $this->svc->complete(2, $a->id),
            'reopen' => fn () => $this->svc->reopen(2, $a->id),
            'delete' => fn () => $this->svc->delete(2, $a->id),
        ];
        foreach ($attempts as $name => $call) {
            try {
                $call();
                $this->fail("$name on someone else's item must be not found");
            } catch (TodoNotFound $e) {
                $this->assertSame($e->getMessage(), (new TodoNotFound(999999))->getMessage(), "$name: same answer as for a missing item");
            }
        }
        // Nothing of A's changed.
        $row = $this->svc->get(1, $a->id);
        $this->assertSame('A item', $row->title);
        $this->assertFalse($row->isDone());
        $this->assertFalse($row->starred);
        $this->assertNull($row->deletedAt);

        // clearDone and sync only ever see the caller's rows.
        $this->svc->complete(1, $a->id);
        $this->assertSame(0, $this->svc->clearDone(2));
        $this->assertSame(['B item'], $this->titles($this->svc->open(2)));
        $this->assertSame([], $this->svc->changedSince(3, new \DateTimeImmutable('2000-01-01')));
        $this->assertSame([$b->id], array_map(static fn ($i): int => $i->id, $this->svc->changedSince(2, new \DateTimeImmutable('2000-01-01'))));
        $this->assertSame(1, $this->svc->clearDone(1));
        $this->assertSame(1, $this->svc->openCount(2));
    }

    public function testMissingItemIsNotFound(): void
    {
        $this->expectException(TodoNotFound::class);
        $this->svc->get(1, 424242);
    }

    public function testOpenCapAndRoomComingBack(): void
    {
        $this->db->execute(
            'INSERT INTO todo_items (owner_user_id, title, created_at, updated_at) SELECT 1, CONCAT("t", seq), "2026-01-01 00:00:00", "2026-01-01 00:00:00" FROM (' . $this->seq(TodoRules::MAX_OPEN) . ') s'
        );
        $this->assertSame(TodoRules::MAX_OPEN, $this->svc->openCount(1));
        try {
            $this->svc->add(1, 'one too many');
            $this->fail('cap');
        } catch (TodoLimitReached) {
            $this->addToAssertionCount(1);
        }
        $this->svc->add(2, 'other owner is not affected');
        $first = $this->svc->open(1)[0];
        $this->svc->complete(1, $first->id);
        $this->svc->add(1, 'room after a tick');
        $this->assertSame(TodoRules::MAX_OPEN, $this->svc->openCount(1));
        $this->expectException(TodoLimitReached::class);
        $this->svc->reopen(1, $first->id);
    }

    /** SQL producing seq 1..n without vendor-specific features. */
    private function seq(int $n): string
    {
        $digits = '(SELECT 0 d UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4 UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9)';

        return "SELECT a.d + b.d * 10 + c.d * 100 + e.d * 1000 + 1 AS seq FROM $digits a, $digits b, $digits c, $digits e WHERE a.d + b.d * 10 + c.d * 100 + e.d * 1000 < $n";
    }

    public function testTitleAndNotesCapsReachTheDatabaseIntact(): void
    {
        $i = $this->svc->add(1, str_repeat('é', TodoRules::MAX_TITLE), null, false, str_repeat('ñ', TodoRules::MAX_NOTES));
        $back = $this->svc->get(1, $i->id);
        $this->assertSame(TodoRules::MAX_TITLE, mb_strlen($back->title));
        $this->assertSame(TodoRules::MAX_NOTES, mb_strlen((string) $back->notes));
        $this->expectException(\InvalidArgumentException::class);
        $this->svc->add(1, str_repeat('x', TodoRules::MAX_TITLE + 1));
    }

    public function testDueStateAndOverdueFlag(): void
    {
        $y = $this->svc->add(1, 'yesterday', '2026-12-13');
        $t = $this->svc->add(1, 'today', 'today');
        $f = $this->svc->add(1, 'later', '2027-01-30');
        $n = $this->svc->add(1, 'none');
        $this->assertSame(['overdue', 'today', 'upcoming', 'none'], [$y->dueState, $t->dueState, $f->dueState, $n->dueState]);
        $this->assertSame(1, $this->svc->overdueCount(1));
        $done = $this->svc->complete(1, $y->id);
        $this->assertSame('none', $done->dueState, 'a ticked item is not overdue');
        $this->assertSame(0, $this->svc->overdueCount(1));
        $this->assertNull($this->svc->update(1, $f->id, ['due' => null])->dueDate);
    }

    public function testTodayFollowsTheOwnersTimeZone(): void
    {
        // 12:00 UTC on the 14th is already the 15th at +14:00 and still the 14th in New York.
        $kiritimati = new TodoService($this->db, $this->clock, new \DateTimeZone('Pacific/Kiritimati'));
        $ny = new TodoService($this->db, $this->clock, new \DateTimeZone('America/New_York'));
        $this->assertSame('2026-12-15', $kiritimati->today());
        $this->assertSame('2026-12-14', $ny->today());
        $this->assertSame('2026-12-16', $kiritimati->add(1, 'x', 'tomorrow')->dueDate);
    }

    public function testStarredFirstThenDueThenOldestAndUndatedLast(): void
    {
        $this->svc->add(1, 'plain-old');
        $this->svc->add(1, 'due-late', '2026-12-30');
        $this->svc->add(1, 'due-soon', '2026-12-16');
        $this->svc->add(1, 'plain-new');
        $this->svc->add(1, 'star-undated', null, true);
        $this->svc->add(1, 'star-dated', '2026-12-20', true);
        $this->assertSame(['star-dated', 'star-undated', 'due-soon', 'due-late', 'plain-old', 'plain-new'], $this->titles($this->svc->open(1)));
    }

    public function testCompleteMovesToDoneReopenBringsItBackAndDoneIsNewestFirst(): void
    {
        $a = $this->svc->add(1, 'a');
        $b = $this->svc->add(1, 'b');
        $this->svc->complete(1, $a->id);
        $this->svc->complete(1, $b->id);
        $this->assertSame([], $this->svc->open(1));
        $this->assertSame(['b', 'a'], $this->titles($this->svc->done(1)));
        $again = $this->svc->complete(1, $a->id);
        $this->assertSame($this->svc->get(1, $a->id)->completedAt, $again->completedAt, 'ticking twice keeps the first time');
        $this->svc->reopen(1, $a->id);
        $this->assertSame(['a'], $this->titles($this->svc->open(1)));
        $this->assertSame(['b'], $this->titles($this->svc->done(1)));
    }

    public function testSoftDeleteKeepsTheRowHidesItAndFeedsSync(): void
    {
        $a = $this->svc->add(1, 'gone');
        $before = new \DateTimeImmutable('2026-12-14 11:00:00', new \DateTimeZone('UTC'));
        $this->svc->delete(1, $a->id);
        $this->assertSame([], $this->svc->open(1));
        $this->assertSame(1, (int) $this->db->fetchOne('SELECT COUNT(*) AS c FROM todo_items WHERE id = ?', [$a->id])['c'], 'row kept');
        $synced = $this->svc->changedSince(1, $before);
        $this->assertCount(1, $synced);
        $this->assertTrue($synced[0]->isDeleted());
        foreach (['get', 'delete', 'complete'] as $op) {
            try {
                $op === 'get' ? $this->svc->get(1, $a->id) : $this->svc->$op(1, $a->id);
                $this->fail("$op on a deleted item");
            } catch (TodoNotFound) {
                $this->addToAssertionCount(1);
            }
        }
        $this->assertSame([], $this->svc->changedSince(1, new \DateTimeImmutable('2030-01-01')));
    }

    public function testClearDoneOnlyRemovesDoneItems(): void
    {
        $a = $this->svc->add(1, 'a');
        $this->svc->add(1, 'b');
        $this->svc->complete(1, $a->id);
        $this->assertSame(1, $this->svc->clearDone(1));
        $this->assertSame([], $this->svc->done(1));
        $this->assertSame(['b'], $this->titles($this->svc->open(1)));
        $this->assertSame(0, $this->svc->clearDone(1), 'nothing left to clear');
    }

    public function testUpdateChangesAndBumpsUpdatedAt(): void
    {
        $a = $this->svc->add(1, 'a', null, false, 'n');
        $u = $this->svc->update(1, $a->id, ['title' => 'a2', 'notes' => '', 'due' => '2026-12-31', 'starred' => true]);
        $this->assertSame(['a2', null, '2026-12-31', true], [$u->title, $u->notes, $u->dueDate, $u->starred]);
        $this->assertGreaterThan($a->updatedAt, $u->updatedAt);
        $same = $this->svc->update(1, $a->id, ['title' => 'a2']);
        $this->assertSame('a2', $same->title, 'an update that changes nothing still succeeds');
        $this->assertSame($same->toArray(), $this->svc->update(1, $a->id, [])->toArray());
    }

    public function testUpdateRejectsUnknownFieldsAndBadValuesWithoutWriting(): void
    {
        $a = $this->svc->add(1, 'a');
        foreach ([['owner_user_id' => 9], ['title' => ''], ['due' => '2026-02-30'], ['notes' => str_repeat('x', 5001)]] as $bad) {
            try {
                $this->svc->update(1, $a->id, $bad);
                $this->fail('expected refusal');
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        $this->assertSame($a->toArray(), $this->svc->get(1, $a->id)->toArray());
    }

    public function testQuotesAndSqlMetacharactersAreData(): void
    {
        $i = $this->svc->add(1, "x'; DROP TABLE todo_items; --", null, false, 'a "b" \\ c %');
        $this->assertSame("x'; DROP TABLE todo_items; --", $this->svc->get(1, $i->id)->title);
    }

    public function testNewItemsCarryBoardDefaults(): void
    {
        $i = $this->svc->add(1, 'Plain');
        $this->assertSame('todo', $i->status);
        $this->assertSame(0, $i->position);
        $this->assertSame('none', $i->priority);
        $this->assertNull($i->list);
        $j = $this->svc->add(1, 'Second', null, false, null, 'HIGH', '  Home   lab ', 'doing');
        $this->assertSame(['doing', 0, 'high', 'Home lab'], [$j->status, $j->position, $j->priority, $j->list]);
        $this->assertSame(1, $this->svc->add(1, 'Third')->position, 'positions are per column');
        $this->assertSame('doing', $j->toArray()['status']);
        $this->expectException(\InvalidArgumentException::class);
        $this->svc->add(1, 'x', null, false, null, null, null, 'done');
    }

    public function testStatusAndCompletedAtStayInStep(): void
    {
        $i = $this->svc->add(1, 'A');
        $d = $this->svc->setStatus(1, $i->id, 'doing');
        $this->assertSame(['doing', null], [$d->status, $d->completedAt]);
        $done = $this->svc->setStatus(1, $i->id, 'done');
        $this->assertSame('done', $done->status);
        $this->assertNotNull($done->completedAt);
        $again = $this->svc->complete(1, $i->id);
        $this->assertSame($done->completedAt, $again->completedAt, 'ticking again keeps the first completion time');
        $back = $this->svc->update(1, $i->id, ['status' => 'doing']);
        $this->assertSame(['doing', null], [$back->status, $back->completedAt]);
        $this->assertSame('todo', $this->svc->reopen(1, $this->svc->complete(1, $i->id)->id)->status, 'reopen goes back to todo');
        $this->assertSame('todo', $this->svc->reopen(1, $i->id)->status, 'reopening an open item changes nothing');
        $this->assertSame(0, (int) $this->db->fetchOne("SELECT COUNT(*) AS c FROM todo_items WHERE (status = 'done') <> (completed_at IS NOT NULL)")['c']);
        $this->expectException(\InvalidArgumentException::class);
        $this->svc->setStatus(1, $i->id, 'blocked');
    }

    public function testMoveReordersAColumnAndAcrossColumns(): void
    {
        $a = $this->svc->add(1, 'A');
        $b = $this->svc->add(1, 'B');
        $c = $this->svc->add(1, 'C');
        $titles = fn (string $col) => $this->titles($this->svc->board(1)[$col]);
        $this->assertSame(['A', 'B', 'C'], $titles('todo'));
        $this->svc->move(1, $c->id, 'todo', 0);
        $this->assertSame(['C', 'A', 'B'], $titles('todo'));
        $this->svc->move(1, $c->id, 'todo', 99);
        $this->assertSame(['A', 'B', 'C'], $titles('todo'), 'past the end means the bottom');
        $this->svc->move(1, $b->id, 'doing', 0);
        $this->assertSame(['A', 'C'], $titles('todo'));
        $this->assertSame(['B'], $titles('doing'));
        $moved = $this->svc->move(1, $a->id, 'doing', 0);
        $this->assertSame(['A', 'B'], $titles('doing'));
        $this->assertSame(0, $moved->position);
        $this->assertSame([0, 1], array_map(static fn ($i) => $i->position, $this->svc->board(1)['doing']));
        $d = $this->svc->move(1, $c->id, 'done', 0);
        $this->assertSame('done', $d->status);
        $this->assertNotNull($d->completedAt);
        $this->assertSame(['C'], $titles('done'));
    }

    public function testMoveBumpsUpdatedAtOnlyForRowsThatShift(): void
    {
        $a = $this->svc->add(1, 'A');
        $b = $this->svc->add(1, 'B');
        $c = $this->svc->add(1, 'C');
        $before = array_column($this->db->fetchAll('SELECT id, updated_at FROM todo_items ORDER BY id'), 'updated_at', 'id');
        $this->svc->move(1, $c->id, 'todo', 1);   // C between A and B: B shifts, A does not
        $after = array_column($this->db->fetchAll('SELECT id, updated_at FROM todo_items ORDER BY id'), 'updated_at', 'id');
        $this->assertSame($before[$a->id], $after[$a->id]);
        $this->assertNotSame($before[$b->id], $after[$b->id]);
        $this->assertNotSame($before[$c->id], $after[$c->id]);
    }

    public function testMoveIsOwnerScoped(): void
    {
        $a = $this->svc->add(1, 'A');
        $this->svc->add(2, 'B');
        foreach ([fn () => $this->svc->move(2, $a->id, 'doing', 0), fn () => $this->svc->setStatus(2, $a->id, 'done')] as $call) {
            try {
                $call();
                $this->fail('another owner moved the item');
            } catch (TodoNotFound) {
                $this->addToAssertionCount(1);
            }
        }
        $this->assertSame('todo', $this->svc->get(1, $a->id)->status);
        $this->assertSame(0, $this->svc->get(1, $a->id)->position);
        $this->assertSame(['B'], $this->titles($this->svc->board(2)['todo']), 'a column of one owner never holds the other owner\'s rows');
    }

    public function testLeavingDoneNeedsRoom(): void
    {
        $i = $this->svc->add(1, 'Finished');
        $this->svc->complete(1, $i->id);
        for ($n = 0; $n < TodoRules::MAX_OPEN; $n++) {
            $this->db->execute("INSERT INTO todo_items (owner_user_id, title, created_at, updated_at, status, position) VALUES (1, 'x', '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'todo', $n)");
        }
        $this->expectException(TodoLimitReached::class);
        $this->svc->move(1, $i->id, 'doing', 0);
    }

    public function testFiltersAndGroups(): void
    {
        $this->svc->add(1, 'Lab low', null, false, null, 'low', 'Lab');
        $this->svc->add(1, 'Lab high', null, false, null, 'high', 'lab', 'doing');
        $this->svc->add(1, 'Home', null, false, null, 'medium', 'Home');
        $this->svc->add(1, 'No list');
        $d = $this->svc->add(1, 'Lab done', null, false, null, 'high', 'Lab');
        $this->svc->complete(1, $d->id);
        $this->svc->add(2, 'Other owner', null, false, null, 'high', 'Lab');

        $this->assertEqualsCanonicalizing(['Lab low', 'Lab high'], $this->titles($this->svc->open(1, ['list' => 'Lab'])), 'list match ignores case');
        $this->assertSame(['Lab high'], $this->titles($this->svc->open(1, ['status' => 'doing'])));
        $this->assertSame(['No list'], $this->titles($this->svc->open(1, ['list' => ''])));
        $this->assertSame(['Lab high'], $this->titles($this->svc->open(1, ['priority' => 'high'])));
        $this->assertSame(['Lab high', 'Home', 'Lab low', 'No list'], $this->titles($this->svc->open(1, ['order' => 'priority'])));
        $this->assertSame(['Lab done'], $this->titles($this->svc->done(1, ['list' => 'Lab', 'priority' => 'high'])));
        $this->assertSame([], $this->svc->done(1, ['priority' => 'low']));
        $this->assertSame(['todo' => 3, 'doing' => 1, 'done' => 1, 'overdue' => 0], $this->svc->counts(1));
        $this->assertSame([['name' => 'Home', 'open' => 1, 'done' => 0], ['name' => 'Lab', 'open' => 2, 'done' => 1]], $this->svc->lists(1));
        $board = $this->svc->board(1, ['list' => 'Lab']);
        $this->assertSame(['Lab low'], $this->titles($board['todo']));
        $this->assertSame(['Lab high'], $this->titles($board['doing']));
        $this->assertSame(['Lab done'], $this->titles($board['done']));
        $this->assertSame([], $this->svc->board(1, [], 0)['done'], 'the done limit cuts the column');
    }

    public function testBadFilterAndFieldValuesAreRefusedWithoutWriting(): void
    {
        $i = $this->svc->add(1, 'A', null, false, null, 'low', 'L');
        foreach ([['status' => 'done'], ['status' => 'x'], ['priority' => 'urgent'], ['order' => 'random'], ['nope' => 1], ['list' => ['a']]] as $f) {
            try {
                $this->svc->open(1, $f);
                $this->fail('accepted filter ' . json_encode($f));
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        try {
            $this->svc->done(1, ['status' => 'todo']);
            $this->fail('done() took a status');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
        foreach ([['priority' => 'urgent'], ['list' => str_repeat('x', 101)], ['status' => 'nope']] as $c) {
            try {
                $this->svc->update(1, $i->id, $c);
                $this->fail('accepted ' . json_encode($c));
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        $u = $this->svc->update(1, $i->id, ['priority' => null, 'list' => '']);
        $this->assertSame(['none', null], [$u->priority, $u->list], 'null or empty clears');
    }

    public function testQuotedFilterValuesAreData(): void
    {
        $this->svc->add(1, 'A', null, false, null, null, "x' OR '1'='1");
        $this->assertSame([], $this->svc->open(1, ['list' => "y' OR '1'='1"]));
        $this->assertCount(1, $this->svc->open(1, ['list' => "x' OR '1'='1"]));
    }

    public function testSubtasksGroupUnderTheirTaskAndCount(): void
    {
        $t = $this->svc->add(1, 'Task');
        $a = $this->svc->add(1, 'Sub A', null, false, null, null, null, 'todo', $t->id);
        $b = $this->svc->add(1, 'Sub B', null, false, null, null, null, 'todo', $t->id);
        $this->assertSame($t->id, $a->parentId);
        $this->assertSame([0, 1], [$a->position, $b->position], 'subtask positions are per parent');
        $this->assertSame(0, $this->svc->add(1, 'Other task')->position - 1, 'top-level positions are not shared with subtasks');
        $this->assertSame(['Task', 'Other task'], $this->titles($this->svc->open(1, ['order' => 'board'])), 'open() lists top-level tasks only');
        $this->svc->complete(1, $a->id);
        $got = $this->svc->get(1, $t->id);
        $this->assertSame([2, 1], [$got->subtaskCount, $got->subtasksDone]);
        $this->assertSame(['Task' => [2, 1]], array_filter(array_column(array_map(static fn ($i) => ['t' => $i->title, 'c' => [$i->subtaskCount, $i->subtasksDone]], $this->svc->open(1, ['order' => 'board'])), 'c', 't'), static fn ($c) => $c[0] > 0));
        $kids = $this->svc->children(1, [$t->id, 999]);
        $this->assertSame(['Sub B', 'Sub A'], $this->titles($kids[$t->id]), 'open subtasks first, done ones after');
        $this->assertArrayNotHasKey(999, $kids);
        $this->assertSame(['Sub B'], $this->titles($this->svc->open(1, ['parent' => $t->id])));
        $this->assertSame(['Sub A'], $this->titles($this->svc->done(1, ['parent' => $t->id])));
        $board = $this->svc->board(1);
        $this->assertSame([$t->id], array_keys($board['children']));
        $this->assertSame(['todo' => 2, 'doing' => 0, 'done' => 0, 'overdue' => 0], $this->svc->counts(1), 'columns count top-level tasks');
        $this->assertSame(3, $this->svc->openCount(1), 'the open count includes subtasks, like the cap');
    }

    public function testSubtaskRulesAreEnforced(): void
    {
        $t = $this->svc->add(1, 'Task');
        $sub = $this->svc->add(1, 'Sub', null, false, null, null, null, 'todo', $t->id);
        $other = $this->svc->add(2, 'Theirs');
        foreach ([
            'a subtask cannot have subtasks' => [\InvalidArgumentException::class, fn () => $this->svc->add(1, 'x', null, false, null, null, null, 'todo', $sub->id)],
            "another owner's task is not a parent" => [TodoNotFound::class, fn () => $this->svc->add(1, 'x', null, false, null, null, null, 'todo', $other->id)],
            'a missing parent' => [TodoNotFound::class, fn () => $this->svc->add(1, 'x', null, false, null, null, null, 'todo', 99999)],
            'a task with subtasks cannot become a subtask' => [\InvalidArgumentException::class, fn () => $this->svc->update(1, $t->id, ['parent' => $this->svc->add(1, 'Y')->id])],
            'not its own subtask' => [\InvalidArgumentException::class, fn () => $this->svc->update(1, $sub->id, ['parent' => $sub->id])],
            'a non-numeric parent' => [\InvalidArgumentException::class, fn () => $this->svc->update(1, $sub->id, ['parent' => 'abc'])],
        ] as $why => [$class, $call]) {
            try {
                $call();
                $this->fail('accepted: ' . $why);
            } catch (\Throwable $e) {
                $this->assertInstanceOf($class, $e, $why);
            }
        }
        $this->assertSame(1, $this->svc->get(1, $t->id)->subtaskCount, 'nothing was written');
    }

    public function testReparentingAndDetaching(): void
    {
        $a = $this->svc->add(1, 'A');
        $b = $this->svc->add(1, 'B');
        $s = $this->svc->add(1, 'S', null, false, null, null, null, 'todo', $a->id);
        $this->assertSame($b->id, $this->svc->update(1, $s->id, ['parent' => $b->id])->parentId);
        $this->assertSame([0, 1], [$this->svc->get(1, $a->id)->subtaskCount, $this->svc->get(1, $b->id)->subtaskCount]);
        $this->assertNull($this->svc->update(1, $s->id, ['parent' => null])->parentId);
        $this->assertContains('S', $this->titles($this->svc->open(1)));
    }

    public function testCompletingATaskCompletesItsSubtasksButNotTheOtherWayRound(): void
    {
        $t = $this->svc->add(1, 'Task');
        $a = $this->svc->add(1, 'A', null, false, null, null, null, 'todo', $t->id);
        $b = $this->svc->add(1, 'B', null, false, null, null, null, 'doing', $t->id);
        $this->svc->complete(1, $a->id);
        $this->svc->complete(1, $b->id);
        $this->assertFalse($this->svc->get(1, $t->id)->isDone(), 'finishing the last subtask does not finish the task');
        $c = $this->svc->add(1, 'C', null, false, null, null, null, 'todo', $t->id);
        $done = $this->svc->complete(1, $t->id);
        $this->assertSame([3, 3], [$done->subtaskCount, $done->subtasksDone]);
        $this->assertSame($done->completedAt, $this->svc->get(1, $c->id)->completedAt);
        $this->assertSame('done', $this->svc->get(1, $c->id)->status);
        $this->svc->reopen(1, $t->id);
        $this->assertSame(3, $this->svc->get(1, $t->id)->subtasksDone, 'reopening a task leaves its subtasks as they were');
        $moved = $this->svc->add(1, 'M');
        $m1 = $this->svc->add(1, 'M1', null, false, null, null, null, 'todo', $moved->id);
        $this->svc->move(1, $moved->id, 'done', 0);
        $this->assertTrue($this->svc->get(1, $m1->id)->isDone(), 'dragging a task to Done finishes its subtasks');
    }

    public function testDeletingATaskDeletesItsSubtasksAndClearDoneFollowsTheTask(): void
    {
        $t = $this->svc->add(1, 'Task');
        $s = $this->svc->add(1, 'Sub', null, false, null, null, null, 'todo', $t->id);
        $this->svc->delete(1, $t->id);
        try {
            $this->svc->get(1, $s->id);
            $this->fail('the subtask survived its task');
        } catch (TodoNotFound) {
            $this->addToAssertionCount(1);
        }
        $this->assertNotNull($this->db->fetchOne('SELECT deleted_at FROM todo_items WHERE id = ' . $s->id)['deleted_at'], 'soft: the row stays for sync');

        $t2 = $this->svc->add(1, 'Task 2');
        $s2 = $this->svc->add(1, 'Sub 2', null, false, null, null, null, 'todo', $t2->id);
        $this->svc->complete(1, $t2->id);
        $reopened = $this->svc->add(1, 'Late sub', null, false, null, null, null, 'todo', $t2->id);   // added to a done task afterwards
        $this->assertSame(1, $this->svc->clearDone(1) >= 1 ? 1 : 0);
        foreach ([$t2->id, $s2->id, $reopened->id] as $id) {
            try {
                $this->svc->get(1, $id);
                $this->fail('clearDone left item ' . $id);
            } catch (TodoNotFound) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testSubtasksCountTowardTheOpenCapAndStayOwnerScoped(): void
    {
        $t = $this->svc->add(1, 'Task');
        $this->db->execute("INSERT INTO todo_items (owner_user_id, title, created_at, updated_at, status, position, parent_id) SELECT 1, 'x', '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'todo', 0, " . $t->id . ' FROM information_schema.COLUMNS a, information_schema.COLUMNS b LIMIT ' . (TodoRules::MAX_OPEN - 1));
        $this->expectException(TodoLimitReached::class);
        $this->svc->add(1, 'one too many', null, false, null, null, null, 'todo', $t->id);
    }

    public function testOtherOwnersCannotSeeSubtasks(): void
    {
        $t = $this->svc->add(1, 'Task');
        $this->svc->add(1, 'Sub', null, false, null, null, null, 'todo', $t->id);
        $this->assertSame([], $this->svc->children(2, [$t->id]));
        $this->assertSame([], $this->svc->open(2, ['parent' => $t->id]));
    }

    public function testNoOpenSubtaskUnderADoneTask(): void
    {
        $t = $this->svc->add(1, 'Task');
        $s = $this->svc->add(1, 'Sub', null, false, null, null, null, 'todo', $t->id);
        $this->svc->complete(1, $t->id);
        $this->assertTrue($this->svc->get(1, $s->id)->isDone());
        foreach ([
            fn () => $this->svc->add(1, 'late', null, false, null, null, null, 'todo', $t->id),
            fn () => $this->svc->reopen(1, $s->id),
            fn () => $this->svc->move(1, $s->id, 'doing', 0),
            fn () => $this->svc->update(1, $this->svc->add(1, 'Loose')->id, ['parent' => $t->id]),
        ] as $call) {
            try {
                $call();
                $this->fail('an open subtask appeared under a done task');
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        $this->svc->reopen(1, $t->id);
        $this->assertSame('todo', $this->svc->reopen(1, $s->id)->status, 'fine once the task is open again');
    }

    public function testUpdateIsAllOrNothing(): void
    {
        $t = $this->svc->add(1, 'Task');
        $done = $this->svc->add(1, 'Done one');
        $this->svc->complete(1, $done->id);
        for ($n = 0; $n < TodoRules::MAX_OPEN; $n++) {
            $this->db->execute("INSERT INTO todo_items (owner_user_id, title, created_at, updated_at, status, position) VALUES (1, 'x', '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'todo', $n)");
        }
        try {
            $this->svc->update(1, $done->id, ['title' => 'renamed', 'parent' => $t->id, 'status' => 'todo']);
            $this->fail('the cap was not enforced');
        } catch (TodoLimitReached) {
            $this->addToAssertionCount(1);
        }
        $again = $this->svc->get(1, $done->id);
        $this->assertSame(['Done one', null, 'done'], [$again->title, $again->parentId, $again->status], 'a failed update changed nothing');
    }
}
