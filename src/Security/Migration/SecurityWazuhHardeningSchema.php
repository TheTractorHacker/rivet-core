<?php

declare(strict_types=1);

namespace RivetCore\Security\Migration;

/**
 * The tables of migration 0075: the Wazuh group-to-client mapping and the agent-to-device suggestions of a company-wide connection. Additive, CREATE TABLE IF NOT
 * EXISTS, no foreign keys. The columns it adds to existing tables (`security_wazuh_link.connection_key`, `security_provider_health.failure_streak`) are added by
 * {@see Migration0075WazuhConnectionHardening}.
 *
 * @internal
 */
final class SecurityWazuhHardeningSchema
{
    /** @return array<string,string> table name => CREATE TABLE IF NOT EXISTS statement */
    public static function tables(): array
    {
        return [
            // A Wazuh group decides which client owns the agents in it (company-wide connection only).
            'security_wazuh_group_map' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `security_wazuh_group_map` (
  `group_name` varchar(128) NOT NULL,
  `client_id` int(11) NOT NULL,
  `updated_by` int(11) DEFAULT NULL,
  `updated_at` datetime NOT NULL,
  PRIMARY KEY (`group_name`),
  KEY `idx_security_wazuh_group_client` (`client_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
            // A host-name match under a company-wide connection that a person has to confirm. One row per agent and candidate device; state is pending or rejected.
            'security_wazuh_suggestion' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `security_wazuh_suggestion` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `connection_key` varchar(80) NOT NULL,
  `agent_id` varchar(64) NOT NULL,
  `agent_name` varchar(190) NOT NULL DEFAULT '',
  `client_id` int(11) NOT NULL,
  `device_id` bigint(20) NOT NULL,
  `state` varchar(16) NOT NULL DEFAULT 'pending',
  `created_at` datetime NOT NULL,
  `decided_by` int(11) DEFAULT NULL,
  `decided_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_security_wazuh_suggestion` (`connection_key`,`agent_id`,`device_id`),
  KEY `idx_security_wazuh_suggestion_state` (`state`,`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
        ];
    }
}
