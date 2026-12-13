<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm\RemoteProvider;

use RivetCore\Migration\CoreMigrations;
use RivetCore\Rmm\Migration\Migration0058RemoteProvider;
use RivetCore\Tests\Support\RmmTestCase;

/** Migration 0058: registered last, creates one table on a fresh and on an upgraded database, idempotent, touches nothing else. */
final class RemoteProviderMigrationTest extends RmmTestCase
{
    public function testItIsRegisteredLastWithItsIdOnceAndTheFeatureDefaultsOff(): void
    {
        $ids = array_map(static fn ($m): string => $m->id(), CoreMigrations::all());
        $this->assertSame('0059_rmm_storage_scan', end($ids), 'a later migration may follow 0058');
        $this->assertSame('0058_rmm_client_remote_provider', $ids[count($ids) - 2]);
        $this->assertCount(1, array_keys($ids, '0058_rmm_client_remote_provider', true));
        $this->assertFalse($this->h->module->settings()->featureOn('remote_providers'));
    }

    public function testFreshDatabaseHasTheTable(): void
    {
        $cols = array_column($this->h->rows("SELECT COLUMN_NAME AS c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'rmm_client_remote_provider' ORDER BY ORDINAL_POSITION"), 'c');
        $this->assertSame(['client_id', 'provider', 'updated_by', 'updated_at'], $cols);
        $this->assertSame(0, (int) $this->h->one('SELECT COUNT(*) FROM rmm_client_remote_provider'), 'no row: every client keeps Mesh');
    }

    public function testUpgradeFromBefore0058IsAdditiveAndIdempotent(): void
    {
        $this->h->q('DROP TABLE rmm_client_remote_provider');
        // Before the table exists a client reads as Mesh and a launch still works the old way.
        $this->assertSame('mesh', $this->h->module->remoteProviders()->configuredId($this->h->clientA));
        $policyRows = (int) $this->h->one('SELECT COUNT(*) FROM rmm_client_remote_policy');
        $m = new Migration0058RemoteProvider();
        $m->up($this->h->db);
        $this->assertTrue($this->h->module->remoteProviderStore()->setClientProvider($this->h->clientA, 'mesh', 1));
        $m->up($this->h->db);   // a second run changes nothing and loses nothing
        $this->assertSame('mesh', $this->h->module->remoteProviderStore()->clientProvider($this->h->clientA));
        $this->assertSame($policyRows, (int) $this->h->one('SELECT COUNT(*) FROM rmm_client_remote_policy'));
    }
}
