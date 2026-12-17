<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * ClamAV provider tables, see {@see ClamAvSchema}. Additive and idempotent (CREATE TABLE IF NOT EXISTS); no row is written and the `clamav` switch stays off.
 *
 * @internal
 */
final class Migration0068ClamAv implements MigrationInterface
{
    public function id(): string
    {
        return '0068_clamav';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (ClamAvSchema::tables() as $ddl) {
            $database->execute($ddl);
        }
    }
}
