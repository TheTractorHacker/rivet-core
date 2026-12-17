<?php

declare(strict_types=1);

namespace RivetCore\Security\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * Security dashboard and alerting: provider health snapshots and alert state, see {@see SecurityDashboardSchema}. Additive and idempotent (CREATE TABLE IF NOT EXISTS), no row written.
 *
 * @internal
 */
final class Migration0070SecurityDashboard implements MigrationInterface
{
    public function id(): string
    {
        return '0070_security_dashboard';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (SecurityDashboardSchema::tables() as $ddl) {
            $database->execute($ddl);
        }
    }
}
