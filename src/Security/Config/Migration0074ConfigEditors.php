<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * The editor record of configuration profiles and revisions, see {@see ConfigEditorSchema}. Additive and idempotent (CREATE TABLE IF NOT EXISTS); writes no
 * row and alters nothing: drafts and approvals that exist before the upgrade have no rows and are read through their recorded creator and updater.
 *
 * @internal
 */
final class Migration0074ConfigEditors implements MigrationInterface
{
    public function id(): string
    {
        return '0074_config_editors';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (ConfigEditorSchema::tables() as $ddl) {
            $database->execute($ddl);
        }
    }
}
