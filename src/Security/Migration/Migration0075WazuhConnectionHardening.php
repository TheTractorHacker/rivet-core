<?php

declare(strict_types=1);

namespace RivetCore\Security\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;
use RivetCore\Security\Wazuh\WazuhConnectionIdentity;

/**
 * Wazuh connection hardening. Adds `security_wazuh_link.connection_key` (which connection made the link), `security_provider_health.failure_streak` (consecutive
 * failed health checks) and the tables of {@see SecurityWazuhHardeningSchema}; then deals with the links that exist already, which carry no identity:
 *
 *  - a link of a client with a Wazuh connection of its own is kept (and given that connection's identity) only when it was made after the connection row was last
 *    saved: the row existed, unchanged, when the link was made, and a client's own row always wins, so that connection made the link;
 *  - every other link is removed: it was made under the company-wide connection or before the row was last changed, so which manager it came from cannot be told.
 *    The Wazuh findings of those agents are resolved with it; the next sync links the agents again by the rules in force and reopens whatever is still true.
 *
 * Idempotent: a repeat run finds every link with an identity and changes nothing. Touches only Core-owned tables.
 *
 * @internal
 */
final class Migration0075WazuhConnectionHardening implements MigrationInterface
{
    public function id(): string
    {
        return '0075_wazuh_connection_hardening';
    }

    public function up(DatabaseInterface $database): void
    {
        $this->addColumn($database, 'security_wazuh_link', 'connection_key', "varchar(80) NOT NULL DEFAULT ''");
        $this->addColumn($database, 'security_provider_health', 'failure_streak', 'int(11) NOT NULL DEFAULT 0');
        foreach (SecurityWazuhHardeningSchema::tables() as $ddl) {
            $database->execute($ddl);
        }
        $this->settleExistingLinks($database);
    }

    private function addColumn(DatabaseInterface $database, string $table, string $column, string $definition): void
    {
        $has = $database->fetchOne('SELECT COUNT(*) AS c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?', [$table, $column]);
        if ((int) ($has['c'] ?? 0) === 0) {
            $database->execute("ALTER TABLE `$table` ADD COLUMN `$column` $definition");
        }
    }

    private function settleExistingLinks(DatabaseInterface $database): void
    {
        $legacy = $database->fetchAll("SELECT client_id, agent_id, linked_at FROM security_wazuh_link WHERE connection_key = ''");
        if ($legacy === []) {
            return;
        }
        $own = [];
        foreach ($database->fetchAll("SELECT id, client_id, settings_json, updated_at FROM security_integration WHERE provider = 'wazuh' AND client_id > 0") as $r) {
            $settings = json_decode((string) ($r['settings_json'] ?? ''), true);
            $url = is_array($settings) && is_string($settings['manager_url'] ?? null) ? $settings['manager_url'] : '';
            $own[(int) $r['client_id']] = ['key' => WazuhConnectionIdentity::of((int) $r['id'], $url), 'updated_at' => (string) $r['updated_at']];
        }
        $now = gmdate('Y-m-d H:i:s');
        foreach ($legacy as $l) {
            $client = (int) $l['client_id'];
            $agent = (string) $l['agent_id'];
            if (isset($own[$client]) && (string) $l['linked_at'] >= $own[$client]['updated_at']) {
                $database->execute('UPDATE security_wazuh_link SET connection_key = ? WHERE client_id = ? AND agent_id = ?', [$own[$client]['key'], $client, $agent]);
                continue;
            }
            $database->execute('DELETE FROM security_wazuh_link WHERE client_id = ? AND agent_id = ? AND connection_key = ?', [$client, $agent, '']);
            $database->execute(
                "UPDATE security_finding SET status = 'resolved', status_by = NULL, status_at = ? WHERE client_id = ? AND provider = 'wazuh' AND status IN ('open','acknowledged') AND external_id IN (?, ?, ?)",
                [$now, $client, 'agent:' . $agent . ':vulnerability', 'agent:' . $agent . ':sca', 'agent:' . $agent . ':fim']
            );
        }
    }
}
