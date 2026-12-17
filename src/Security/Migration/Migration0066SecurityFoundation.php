<?php

declare(strict_types=1);

namespace RivetCore\Security\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * Security module foundation: provider integrations, findings and device state, see {@see SecuritySchema}. Additive and idempotent (CREATE TABLE IF NOT EXISTS).
 * Nothing existing is altered, no row is written and every Security switch stays off.
 *
 * @internal
 */
final class Migration0066SecurityFoundation implements MigrationInterface
{
    public function id(): string
    {
        return '0066_security_foundation';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (SecuritySchema::tables() as $ddl) {
            $database->execute($ddl);
        }
    }
}
