<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Documents;

use PHPUnit\Framework\TestCase;
use RivetCore\Documents\Migration\DocumentsSchema;
use RivetCore\Documents\Migration\Migration0062DocumentTemplates;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\ScratchDb;

/** Migration 0062: two tables, additive, idempotent, keeps data on a re-run, alters nothing else. */
final class DocumentsMigrationTest extends TestCase
{
    private MysqliDatabase $db;

    protected function setUp(): void
    {
        $m = ScratchDb::connect();
        if ($m === null) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME not set (scratch DB required).');
        }
        $this->db = new MysqliDatabase($m);
        $this->db->execute('DROP TABLE IF EXISTS doc_template_versions');
        $this->db->execute('DROP TABLE IF EXISTS doc_templates');
    }

    /** @return list<string> */
    private function columns(string $table): array
    {
        return array_column($this->db->fetchAll('SELECT COLUMN_NAME AS c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION', [$table]), 'c');
    }

    public function testItIsRegisteredLastWithAUniqueIdAndTheNextNumber(): void
    {
        $ids = array_map(static fn ($m): string => $m->id(), CoreMigrations::all());
        $this->assertSame('0064_vulnerability_scanning', end($ids), '0062 was last until the vulnerability scanning migration (0063 is reserved for the to-do module)');
        $this->assertCount(1, array_keys($ids, '0062_document_templates', true));
        $this->assertSame(array_values(array_unique($ids)), $ids);
    }

    public function testCreatesTheTwoTablesWithTheirColumnsAndIndexes(): void
    {
        (new Migration0062DocumentTemplates())->up($this->db);
        $this->assertSame(['id', 'template_key', 'client_id', 'doc_type', 'title', 'created_by', 'created_at', 'archived_at'], $this->columns('doc_templates'));
        $this->assertSame(['id', 'template_id', 'version_no', 'state', 'source', 'body', 'meta_json', 'content_hash', 'based_on_version_id', 'change_note', 'author_user_id', 'created_at', 'updated_at', 'published_at', 'published_by', 'archived_at'], $this->columns('doc_template_versions'));
        $unique = $this->db->fetchAll("SELECT INDEX_NAME AS i FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('doc_templates','doc_template_versions') AND NON_UNIQUE = 0 AND INDEX_NAME <> 'PRIMARY' GROUP BY INDEX_NAME ORDER BY INDEX_NAME");
        $this->assertSame(['uniq_doc_template_key_scope', 'uniq_doc_version_no'], array_column($unique, 'i'));
        $this->assertSame(0, (int) $this->db->fetchOne('SELECT COUNT(*) AS c FROM doc_templates')['c'], 'no row is written: nothing is on');
        $this->assertSame(0, (int) $this->db->fetchOne('SELECT COUNT(*) AS c FROM doc_template_versions')['c']);
    }

    public function testRunningItAgainChangesNothingAndLosesNothing(): void
    {
        $m = new Migration0062DocumentTemplates();
        $m->up($this->db);
        $this->db->execute("INSERT INTO doc_templates (template_key, title, created_at) VALUES ('kept', 'Kept', '2026-01-01 00:00:00')");
        $id = (int) $this->db->fetchOne("SELECT id FROM doc_templates WHERE template_key = 'kept'")['id'];
        $this->db->execute("INSERT INTO doc_template_versions (template_id, version_no, body, content_hash, created_at, updated_at) VALUES (?, 1, 'b', ?, '2026-01-01 00:00:00', '2026-01-01 00:00:00')", [$id, str_repeat('a', 64)]);
        $shape = [$this->columns('doc_templates'), $this->columns('doc_template_versions')];
        $m->up($this->db);
        $m->up($this->db);
        $this->assertSame($shape, [$this->columns('doc_templates'), $this->columns('doc_template_versions')]);
        $this->assertSame(1, (int) $this->db->fetchOne('SELECT COUNT(*) AS c FROM doc_templates')['c']);
        $this->assertSame('draft', $this->db->fetchOne('SELECT state FROM doc_template_versions WHERE template_id = ?', [$id])['state'], 'column default');
    }

    public function testTheUniqueKeysHoldAtTheDatabase(): void
    {
        (new Migration0062DocumentTemplates())->up($this->db);
        $this->db->execute("INSERT INTO doc_templates (template_key, client_id, title, created_at) VALUES ('k', 0, 'a', '2026-01-01 00:00:00')");
        $this->db->execute("INSERT INTO doc_templates (template_key, client_id, title, created_at) VALUES ('k', 5, 'b', '2026-01-01 00:00:00')");
        $this->expectException(\Throwable::class);
        $this->db->execute("INSERT INTO doc_templates (template_key, client_id, title, created_at) VALUES ('k', 0, 'dup', '2026-01-01 00:00:00')");
    }

    public function testEveryStatementIsAdditiveOnly(): void
    {
        foreach (DocumentsSchema::tables() as $name => $ddl) {
            $this->assertMatchesRegularExpression('/^CREATE TABLE IF NOT EXISTS `' . $name . '`/', $ddl);
            $this->assertDoesNotMatchRegularExpression('/\b(ALTER|DROP|UPDATE|DELETE|TRUNCATE|INSERT|FOREIGN KEY)\b/i', $ddl);
            $this->assertStringContainsString('ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci', $ddl);
        }
    }

    public function testItStartsFromAnyOlderDatabaseThroughTheRunner(): void
    {
        $this->db->execute('DROP TABLE IF EXISTS rivet_core_migrations');
        $runner = new \RivetCore\Migration\MigrationRunner($this->db, [new Migration0062DocumentTemplates()], new \RivetCore\Tests\Support\FixedClock());
        $this->assertSame(['0062_document_templates'], $runner->run());
        $this->assertSame([], $runner->run(), 'a second run applies nothing');
    }
}
