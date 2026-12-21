<?php

declare(strict_types=1);

namespace RivetCore\Security\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * The result of the last Wazuh sync per connection, see {@see SecurityWazuhSyncStateSchema}. Additive and idempotent, no row written.
 *
 * @internal
 */
final class Migration0073WazuhSyncState implements MigrationInterface
{
    public function id(): string
    {
        return '0073_wazuh_sync_state';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (SecurityWazuhSyncStateSchema::tables() as $ddl) {
            $database->execute($ddl);
        }
    }
}
