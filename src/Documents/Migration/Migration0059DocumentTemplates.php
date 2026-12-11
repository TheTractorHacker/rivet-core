<?php

declare(strict_types=1);

namespace RivetCore\Documents\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * Document templates and their immutable versions: two new Core-owned tables, see {@see DocumentsSchema}. Additive and idempotent
 * (CREATE TABLE IF NOT EXISTS). Nothing existing is altered, no row is written and nothing is switched on: with no template stored
 * no edition behaviour changes.
 *
 * @internal
 */
final class Migration0059DocumentTemplates implements MigrationInterface
{
    public function id(): string
    {
        return '0059_document_templates';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (DocumentsSchema::tables() as $ddl) {
            $database->execute($ddl);
        }
    }
}
