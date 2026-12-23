<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Todo;

use PHPUnit\Framework\TestCase;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\ScratchDb;
use RivetCore\Todo\Migration\Migration0063TodoItems;
use RivetCore\Todo\Migration\Migration0065TodoBoard;
use RivetCore\Todo\Migration\TodoSchema;

/** Migration 0063: one table, additive, idempotent, keeps data on a re-run. */
final class TodoMigrationTest extends TestCase
{
    private MysqliDatabase $db;

    protected function setUp(): void
    {
        $m = ScratchDb::connect();
        if ($m === null) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME not set (scratch DB required).');
        }
        $this->db = new MysqliDatabase($m);
        $this->db->execute('DROP TABLE IF EXISTS todo_items');
    }

    /** @return list<string> */
    private function columns(): array
    {
        return array_column($this->db->fetchAll("SELECT COLUMN_NAME AS c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'todo_items' ORDER BY ORDINAL_POSITION"), 'c');
    }

    public function testItIsRegisteredOnceWithTheNextNumber(): void
    {
        $ids = array_map(static fn ($m): string => $m->id(), CoreMigrations::all());
        $this->assertContains('0063_todo_items', $ids);
        $this->assertContains('0065_todo_board', $ids, 'later migrations may follow; this only pins that the to-do board migration is registered');
        $this->assertCount(1, array_keys($ids, '0063_todo_items', true));
        $this->assertSame(array_values(array_unique($ids)), $ids);
    }

    public function testCreatesTheTableAndWritesNoRow(): void
    {
        (new Migration0063TodoItems())->up($this->db);
        $this->assertSame(['id', 'owner_user_id', 'title', 'notes', 'due_date', 'starred', 'completed_at', 'created_at', 'updated_at', 'deleted_at'], $this->columns());
        $this->assertSame(0, (int) $this->db->fetchOne('SELECT COUNT(*) AS c FROM todo_items')['c']);
    }

    public function testRunningItAgainChangesNothingAndLosesNothing(): void
    {
        $m = new Migration0063TodoItems();
        $m->up($this->db);
        $this->db->execute("INSERT INTO todo_items (owner_user_id, title, created_at, updated_at) VALUES (3, 'kept', '2026-01-01 00:00:00', '2026-01-01 00:00:00')");
        $shape = $this->columns();
        $m->up($this->db);
        $m->up($this->db);
        $this->assertSame($shape, $this->columns());
        $this->assertSame(1, (int) $this->db->fetchOne('SELECT COUNT(*) AS c FROM todo_items')['c']);
        $this->assertSame('0', (string) $this->db->fetchOne('SELECT starred FROM todo_items')['starred'], 'column default');
    }

    public function testEveryStatementIsAdditiveOnly(): void
    {
        foreach (TodoSchema::tables() as $name => $ddl) {
            $this->assertMatchesRegularExpression('/^CREATE TABLE IF NOT EXISTS `' . $name . '`/', $ddl);
            $this->assertDoesNotMatchRegularExpression('/\b(ALTER|DROP|UPDATE|DELETE|TRUNCATE|INSERT|FOREIGN KEY)\b/i', $ddl);
            $this->assertStringContainsString('ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci', $ddl);
        }
    }

    public function testItStartsFromAnyOlderDatabaseThroughTheRunner(): void
    {
        $this->db->execute('DROP TABLE IF EXISTS rivet_core_migrations');
        $runner = new \RivetCore\Migration\MigrationRunner($this->db, [new Migration0063TodoItems()], new \RivetCore\Tests\Support\FixedClock());
        try {
            $this->assertSame(['0063_todo_items'], $runner->run());
            $this->assertSame([], $runner->run());
        } finally {
            // leave no ledger behind: a lone 0063 row would make the next test that runs every migration on this database believe the others were applied
            $this->db->execute('DROP TABLE IF EXISTS rivet_core_migrations');
        }
    }

    public function testBoardMigrationUpgradesExistingRowsAndIsIdempotent(): void
    {
        (new Migration0063TodoItems())->up($this->db);
        $this->db->execute("INSERT INTO todo_items (owner_user_id, title, completed_at, created_at, updated_at) VALUES (3, 'open', NULL, '2026-01-01 00:00:00', '2026-01-01 00:00:00'), (3, 'finished', '2026-01-02 00:00:00', '2026-01-01 00:00:00', '2026-01-02 00:00:00')");
        $m = new Migration0065TodoBoard();
        $m->up($this->db);
        $rows = $this->db->fetchAll('SELECT title, status, priority, list_name, position, id FROM todo_items ORDER BY id');
        $this->assertSame(['todo', 'done'], array_column($rows, 'status'));
        $this->assertSame([0, 0], array_map('intval', array_column($rows, 'priority')));
        $this->assertSame([null, null], array_column($rows, 'list_name'));
        $this->assertSame(array_map('intval', array_column($rows, 'id')), array_map('intval', array_column($rows, 'position')), 'position starts in creation order');
        $this->db->execute("UPDATE todo_items SET position = 7, status = 'doing' WHERE title = 'open'");
        $shape = $this->columns();
        $this->db->execute("UPDATE todo_items SET status = 'todo' WHERE title = 'finished'");   // a run that died after the ALTER
        $m->up($this->db);
        $m->up($this->db);
        $this->assertSame('done', (string) $this->db->fetchOne("SELECT status FROM todo_items WHERE title = 'finished'")['status'], 'the backfill is repaired by a re-run');
        $this->assertSame($shape, $this->columns());
        $this->assertSame('7', (string) $this->db->fetchOne("SELECT position FROM todo_items WHERE title = 'open'")['position'], 're-running rewrites nothing');
        $this->assertSame('doing', (string) $this->db->fetchOne("SELECT status FROM todo_items WHERE title = 'open'")['status']);
        $this->assertGreaterThan(0, (int) $this->db->fetchOne("SELECT COUNT(*) AS c FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'todo_items' AND INDEX_NAME = 'idx_todo_owner_board'")['c']);
    }
}
