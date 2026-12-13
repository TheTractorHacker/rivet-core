<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * The storage scan (RMM Storage tab): three new Core-owned tables, see {@see StorageScanSchema}. Additive and idempotent (CREATE TABLE IF NOT EXISTS). Nothing existing is
 * altered and the `storage_scan` sub-switch stays off.
 *
 * @internal
 */
final class Migration0060StorageScan implements MigrationInterface
{
    public function id(): string
    {
        return '0060_rmm_storage_scan';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (StorageScanSchema::tables() as $ddl) {
            $database->execute($ddl);
        }
    }
}
