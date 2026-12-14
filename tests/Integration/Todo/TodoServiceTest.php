<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Todo;

use PHPUnit\Framework\TestCase;
use RivetCore\Contracts\ClockInterface;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\ScratchDb;
use RivetCore\Todo\Migration\Migration0063TodoItems;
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
}
