<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use PHPUnit\Framework\TestCase;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Tests\Support\GoldenEdition;
use RivetCore\Tests\Support\ScratchDb;

/** Issue #133: the golden replay must not depend on another test having created endpoint_agent_change_records (migration 0030). */
final class GoldenEditionMigrateTest extends TestCase
{
    public function testMigrateCreatesTheChangeRecordsTableAfterTheTableIsDropped(): void
    {
        $m = ScratchDb::connect();
        if ($m === null || !str_contains((string) getenv('RIVETCORE_TEST_DB_NAME'), 'scratch')) {
            $this->markTestSkipped('A scratch database is required.');
        }
        $m->query('DROP TABLE IF EXISTS endpoint_agent_change_records');
        GoldenEdition::migrate($m);
        $r = $m->query("SHOW TABLES LIKE 'endpoint_agent_change_records'");
        $this->assertSame(1, $r->num_rows);
    }

    public function testMigrateCoversEveryCoreMigration(): void
    {
        $src = (string) file_get_contents(dirname(__DIR__, 3) . '/tests/Support/GoldenEdition.php');
        $this->assertStringContainsString('CoreMigrations::all()', $src);
        $this->assertGreaterThan(40, count(CoreMigrations::all()));
    }
}
