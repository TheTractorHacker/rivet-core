<?php

declare(strict_types=1);

namespace RivetCore\Security\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * The stored vulnerable-packages list of Wazuh-linked computers, see {@see SecurityWazuhPackageSchema}. Additive and idempotent, no row written. Nothing reads
 * or writes these tables while the `wazuh` switch is off.
 *
 * @internal
 */
final class Migration0081WazuhVulnerablePackages implements MigrationInterface
{
    public function id(): string
    {
        return '0081_wazuh_vulnerable_packages';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (SecurityWazuhPackageSchema::tables() as $ddl) {
            $database->execute($ddl);
        }
    }
}
