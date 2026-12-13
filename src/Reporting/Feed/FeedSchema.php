<?php

declare(strict_types=1);

namespace RivetCore\Reporting\Feed;

/**
 * The DDL of the reporting feed (#91 phase 3, migration 0059), spelled once so an edition's db.sql can mirror it.
 *
 * `rmm_reporting_tokens` holds only the SHA-256 digest of each token's secret; the secret is shown once at creation and never stored.
 * `rmm_reporting_token_usage` is the per-token, per-hour aggregate (requests and rows) the feed writes instead of one audit row per read.
 *
 * @api
 */
final class FeedSchema
{
    /** @return array<string,string> table name => CREATE TABLE IF NOT EXISTS */
    public static function tables(): array
    {
        return [
            'rmm_reporting_tokens' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `rmm_reporting_tokens` (
  `token_id` int(11) NOT NULL AUTO_INCREMENT,
  `token_selector` char(12) NOT NULL,
  `token_digest` char(64) NOT NULL,
  `label` varchar(100) NOT NULL,
  `scope_clients` text DEFAULT NULL,
  `scope_views` text DEFAULT NULL,
  `rate_per_min` int(11) NOT NULL DEFAULT 60,
  `expires_at` datetime NOT NULL,
  `created_by` int(11) DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `last_used_at` datetime DEFAULT NULL,
  `revoked_at` datetime DEFAULT NULL,
  PRIMARY KEY (`token_id`),
  UNIQUE KEY `uniq_selector` (`token_selector`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
            'rmm_reporting_token_usage' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `rmm_reporting_token_usage` (
  `token_id` int(11) NOT NULL,
  `hour_start` datetime NOT NULL,
  `requests` int(11) NOT NULL DEFAULT 0,
  `rows_returned` bigint(20) NOT NULL DEFAULT 0,
  PRIMARY KEY (`token_id`,`hour_start`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
        ];
    }
}
