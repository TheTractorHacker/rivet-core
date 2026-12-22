<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * Company-wide rollouts: the table `security_config_rollout` (one row per rollout of a company-wide revision), the table `security_config_company_skip` (a device a
 * rollout left alone because a more specific profile applied, so it can be shown as not covered when that profile is gone) and the column
 * `security_config_deployment.rollout_id` that ties the per-department deployments of one rollout together (null for every deployment that exists before
 * the upgrade, and for any deployment that is not part of a rollout). Additive and repeatable: the table is CREATE TABLE IF NOT EXISTS, the column is added
 * only when it is missing; no row is read or written.
 *
 * @internal
 */
final class Migration0079ConfigRollouts implements MigrationInterface
{
    public function id(): string
    {
        return '0079_config_rollouts';
    }

    public function up(DatabaseInterface $database): void
    {
        $database->execute('CREATE TABLE IF NOT EXISTS `security_config_rollout` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `revision_id` bigint(20) NOT NULL,
  `profile_id` bigint(20) NOT NULL,
  `created_by` int(11) NOT NULL,
  `created_by_role` varchar(32) NOT NULL,
  `created_at` datetime NOT NULL,
  `promoted_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_security_config_rollout_profile` (`profile_id`),
  KEY `idx_security_config_rollout_revision` (`revision_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci');
        $database->execute('CREATE TABLE IF NOT EXISTS `security_config_company_skip` (
  `profile_id` bigint(20) NOT NULL,
  `device_id` bigint(20) NOT NULL,
  `layer` varchar(8) NOT NULL,
  `created_at` datetime NOT NULL,
  PRIMARY KEY (`profile_id`,`device_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci');
        $has = $database->fetchOne("SELECT COUNT(*) AS c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'security_config_deployment' AND COLUMN_NAME = 'rollout_id'");
        if ((int) ($has['c'] ?? 0) === 0) {
            $database->execute('ALTER TABLE `security_config_deployment` ADD COLUMN `rollout_id` bigint(20) DEFAULT NULL, ADD KEY `idx_security_config_deployment_rollout` (`rollout_id`)');
        }
    }
}
