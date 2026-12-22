<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

/**
 * The editor record of configuration management, created by migration 0074. `revision_id` 0 is the open draft: everyone who wrote its body since the last
 * revision; publishing moves those rows to the new revision, so a revision keeps the list of who wrote it. `user_id` 0 with role `unknown` stands for a
 * writer Core could not identify (a draft from before the record existed). CREATE TABLE IF NOT EXISTS, no rows written, no foreign keys.
 * Do not edit a released statement, add a migration instead.
 *
 * @internal
 */
final class ConfigEditorSchema
{
    /** @return array<string,string> */
    public static function tables(): array
    {
        return [
            'security_config_editor' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `security_config_editor` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `client_id` int(11) NOT NULL,
  `profile_id` bigint(20) NOT NULL,
  `revision_id` bigint(20) NOT NULL DEFAULT 0,
  `user_id` int(11) NOT NULL,
  `role` varchar(32) NOT NULL,
  `edited_at` datetime NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_security_config_editor` (`client_id`,`profile_id`,`revision_id`,`user_id`),
  KEY `idx_security_config_editor_revision` (`client_id`,`revision_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
        ];
    }
}
