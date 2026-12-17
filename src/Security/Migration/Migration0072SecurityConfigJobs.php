<?php

declare(strict_types=1);

namespace RivetCore\Security\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * Configuration management agent jobs: the ledger of `sec_config_apply` and `sec_config_hash` jobs, see {@see SecurityConfigJobSchema}. Additive and idempotent, no row written.
 *
 * @internal
 */
final class Migration0072SecurityConfigJobs implements MigrationInterface
{
    public function id(): string
    {
        return '0072_security_config_jobs';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (SecurityConfigJobSchema::tables() as $ddl) {
            $database->execute($ddl);
        }
    }
}
