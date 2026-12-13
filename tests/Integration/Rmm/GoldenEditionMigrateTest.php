<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use PHPUnit\Framework\TestCase;
use RivetCore\Tests\Support\GoldenEdition;
use RivetCore\Tests\Support\ScratchDb;

/**
 * Issue #133 item 1: the golden replay must not depend on another test having created endpoint_agent_change_records (migration 0030).
 * Upstream already fixed that (d02e577); these tests pin the behaviour. They run DROP TABLE on the scratch database (guarded by the
 * 'scratch' name check), so they must not run in parallel with other tests that use it.
 */
final class GoldenEditionMigrateTest extends TestCase
{
    /** 0030 (the one #133 named) and a later migration (0058). */
    private const TABLES = ['endpoint_agent_change_records', 'rmm_client_remote_provider'];

    private function scratch(): \mysqli
    {
        $m = ScratchDb::connect();
        if ($m === null || !str_contains((string) getenv('RIVETCORE_TEST_DB_NAME'), 'scratch')) {
            $this->markTestSkipped('A scratch database is required.');
        }

        return $m;
    }

    private function exists(\mysqli $m, string $table): bool
    {
        $r = $m->query("SHOW TABLES LIKE '" . $m->real_escape_string($table) . "'");

        return $r !== false && $r->num_rows === 1;
    }

    public function testMigrateRecreatesDroppedTables(): void
    {
        $m = $this->scratch();
        foreach (self::TABLES as $t) {
            $m->query("DROP TABLE IF EXISTS `$t`");
            $this->assertFalse($this->exists($m, $t), "$t should be gone before migrate()");
        }
        GoldenEdition::migrate($m);
        foreach (self::TABLES as $t) {
            $this->assertTrue($this->exists($m, $t), "migrate() did not create $t");
        }
    }

    public function testMigrateIsIdempotent(): void
    {
        $m = $this->scratch();
        GoldenEdition::migrate($m);
        GoldenEdition::migrate($m);
        foreach (self::TABLES as $t) {
            $this->assertTrue($this->exists($m, $t));
        }
    }
}
