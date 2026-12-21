<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * ClamAV finding details, see {@see ClamAvFindingDetailSchema}. Additive and idempotent (CREATE TABLE IF NOT EXISTS); no row is written and no switch changes.
 *
 * @internal
 */
final class Migration0076ClamAvFindingDetail implements MigrationInterface
{
    public function id(): string
    {
        return '0076_clamav_finding_detail';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (ClamAvFindingDetailSchema::tables() as $ddl) {
            $database->execute($ddl);
        }
    }
}
