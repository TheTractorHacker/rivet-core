<?php

declare(strict_types=1);

namespace RivetCore\Security\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * The stored agent list per Wazuh connection, see {@see SecurityWazuhAgentSnapshotSchema}. Additive and idempotent, no row written.
 *
 * @internal
 */
final class Migration0080WazuhAgentSnapshot implements MigrationInterface
{
    public function id(): string
    {
        return '0080_wazuh_agent_snapshot';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (SecurityWazuhAgentSnapshotSchema::tables() as $ddl) {
            $database->execute($ddl);
        }
    }
}
