<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv\Migration;

/**
 * The table of migration 0076: what the ClamAV provider knows about one of its findings beyond the finding row (`security_finding` has no room for it): the
 * SHA-256 the agent read after the scan, the exact file path when it differs from the redacted one shown in the finding's title (a path can hold a secret; the title is what leaves the application in alerts, tickets and webhooks), the mark "unverified", and the outcome of the last quarantine or restore that did not go through. One row per
 * finding (keyed by the finding's id alone, so it follows the finding when a device moves to another client; the client is the finding's), written only when there is something to keep. CREATE TABLE IF NOT EXISTS; nothing existing is altered and nothing is inserted. No foreign keys.
 * Do not edit a released statement, add a migration instead.
 *
 * @internal
 */
final class ClamAvFindingDetailSchema
{
    /** @return array<string,string> table name => CREATE TABLE IF NOT EXISTS statement (no trailing semicolon) */
    public static function tables(): array
    {
        return [
            'clamav_finding_detail' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `clamav_finding_detail` (
  `finding_id` bigint(20) NOT NULL,
  `sha256` char(64) NOT NULL DEFAULT '',
  `unverified` tinyint(4) NOT NULL DEFAULT 0,
  `path` text DEFAULT NULL,
  `outcome` varchar(32) NOT NULL DEFAULT '',
  `outcome_reason` varchar(40) NOT NULL DEFAULT '',
  `links_remaining` int(11) DEFAULT NULL,
  `outcome_job_id` char(36) DEFAULT NULL,
  `outcome_at` datetime DEFAULT NULL,
  PRIMARY KEY (`finding_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
        ];
    }
}
