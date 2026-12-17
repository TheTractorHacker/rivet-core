<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * Configuration management tables, see {@see ConfigSchema}. Additive and idempotent (CREATE TABLE IF NOT EXISTS); writes no row, alters nothing.
 *
 * @internal
 */
final class Migration0069ConfigManagement implements MigrationInterface
{
    public function id(): string
    {
        return '0069_config_management';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (ConfigSchema::tables() as $ddl) {
            $database->execute($ddl);
        }
    }
}
