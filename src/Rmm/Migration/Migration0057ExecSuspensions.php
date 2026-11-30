<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * The scoped emergency suspension of remote script execution (instance, client, site, group, device): one new Core-owned table, see {@see SuspensionSchema}. Additive
 * and idempotent (CREATE TABLE IF NOT EXISTS). Nothing existing is altered and nothing is suspended by it. Numbering: 0056 is the execution-context migration of the
 * same hardening programme; this one is 0057 and is registered after it.
 *
 * @internal
 */
final class Migration0057ExecSuspensions implements MigrationInterface
{
    public function id(): string
    {
        return '0057_rmm_exec_suspensions';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (SuspensionSchema::tables() as $ddl) {
            $database->execute($ddl);
        }
    }
}
