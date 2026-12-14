<?php

declare(strict_types=1);

namespace RivetCore\Todo\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * The personal to-do table: one new Core-owned table, see {@see TodoSchema}. Additive and idempotent (CREATE TABLE IF NOT EXISTS).
 * Nothing existing is altered, no row is written and nothing is switched on: with the feature off no edition behaviour changes.
 *
 * @internal
 */
final class Migration0063TodoItems implements MigrationInterface
{
    public function id(): string
    {
        return '0063_todo_items';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (TodoSchema::tables() as $ddl) {
            $database->execute($ddl);
        }
    }
}
