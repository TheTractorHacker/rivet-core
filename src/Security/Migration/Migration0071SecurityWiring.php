<?php

declare(strict_types=1);

namespace RivetCore\Security\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * Security wiring: the Wazuh agent to device link and the scheduled-task run times, see {@see SecurityWiringSchema}. Additive and idempotent, no row written.
 *
 * @internal
 */
final class Migration0071SecurityWiring implements MigrationInterface
{
    public function id(): string
    {
        return '0071_security_wiring';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (SecurityWiringSchema::tables() as $ddl) {
            $database->execute($ddl);
        }
    }
}
