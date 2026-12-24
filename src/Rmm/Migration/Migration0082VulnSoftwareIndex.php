<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * An index for "the computers behind one vulnerable application": `rmm_vuln_finding` had none that starts with the software name, so a lookup by name read every
 * finding. Additive and idempotent: the index is only created when information_schema says it is missing; no row is read or written.
 *
 * @internal
 */
final class Migration0082VulnSoftwareIndex implements MigrationInterface
{
    public function id(): string
    {
        return '0082_vuln_software_index';
    }

    public function up(DatabaseInterface $database): void
    {
        $has = $database->fetchOne(
            'SELECT COUNT(*) AS c FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND INDEX_NAME = ?',
            ['rmm_vuln_finding', 'idx_vuln_finding_sw']
        );
        if ((int) ($has['c'] ?? 0) === 0) {
            $database->execute('ALTER TABLE `rmm_vuln_finding` ADD INDEX `idx_vuln_finding_sw` (`software_name`, `status`, `device_id`)');
        }
    }
}
