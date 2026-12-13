<?php

declare(strict_types=1);

namespace RivetCore\Audit\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * The audit chain start boundary (issue #122): audit_chain_head.chain_start_id, NULL by default. NULL means Core's chain covers every
 * row (exactly the behaviour before this migration). A value N makes Core's verifier skip rows with audit_id < N, which an edition with its
 * own sealed history (RivetIT) keeps verifying with its own code. Additive and idempotent; nothing is rewritten and no row is switched on.
 *
 * @internal
 */
final class Migration0059AuditChainStart implements MigrationInterface
{
    public function id(): string
    {
        return '0059_audit_chain_start';
    }

    public function up(DatabaseInterface $database): void
    {
        $has = $database->fetchOne(
            "SELECT COUNT(*) AS c FROM information_schema.COLUMNS
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'audit_chain_head' AND COLUMN_NAME = 'chain_start_id'"
        );
        if ((int) ($has['c'] ?? 0) === 0) {
            $database->execute('ALTER TABLE `audit_chain_head` ADD COLUMN `chain_start_id` int(11) DEFAULT NULL');
        }
    }
}
