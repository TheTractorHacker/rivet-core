<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * The per-client remote access provider (default `mesh`): one new Core-owned table, see {@see RemoteProviderSchema}. Additive and idempotent (CREATE TABLE IF NOT EXISTS).
 * Nothing existing is altered and no setting is switched on: with no row every client keeps using MeshCentral exactly as before.
 *
 * @internal
 */
final class Migration0058RemoteProvider implements MigrationInterface
{
    public function id(): string
    {
        return '0058_rmm_client_remote_provider';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (RemoteProviderSchema::tables() as $ddl) {
            $database->execute($ddl);
        }
    }
}
