<?php

declare(strict_types=1);

namespace RivetCore\Reporting\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;
use RivetCore\Reporting\Feed\FeedSchema;

/**
 * #91 phase 3: the reporting feed's token and usage tables. Two new tables only (CREATE TABLE IF NOT EXISTS, no row written, no existing table touched), so code
 * from before the migration is unaffected and a rollback leaves two unused tables.
 *
 * @internal
 */
final class Migration0061ReportingFeedTokens implements MigrationInterface
{
    public function id(): string
    {
        return '0061_reporting_feed_tokens';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (FeedSchema::tables() as $ddl) {
            $database->execute($ddl);
        }
    }
}
