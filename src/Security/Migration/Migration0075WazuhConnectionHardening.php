<?php

declare(strict_types=1);

namespace RivetCore\Security\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;
use RivetCore\Security\Wazuh\WazuhConnectionIdentity;

/**
 * Wazuh connection hardening. Adds to `security_wazuh_link` the columns `connection_key` (which connection made the link), `agent_name` and `agent_registered`
 * (the agent the link was made with: a manager that reuses an id for another machine is a new agent), `suspended_at`, `missing_count` and `missing_since`
 * (an agent absent from complete reads), `suspended_reason`; `security_wazuh_sync_state.hold_reason`, `hold_since`, `hold_count` (a connection held because many links changed at once)
 * `kinds_json` (why a kind of finding was not read) and `waiting_count` (linked agents a run did not read because the manager lists another computer under their id); `security_integration.row_version` (a conditional write for two administrators saving at once); `security_finding.suspended_at` (hidden until its link is confirmed again); `security_provider_health.failure_streak`,
 * `window_started_at` and `window_failures` (consecutive and recent failed checks); and the tables of {@see SecurityWazuhHardeningSchema}. Then it deals with
 * the links that exist already, which carry no identity:
 *
 *  - a link of a client with a Wazuh connection of its own is kept (and given that connection's identity) only when it was made after the connection row was last
 *    saved: the row existed, unchanged, when the link was made, and a client's own row always wins, so that connection made the link;
 *  - every other link was made under the company-wide connection or before the row was last changed, so which manager it came from cannot be told. It is
 *    **suspended**, not deleted: the link row stays, its Wazuh findings are hidden from the client (their status, alert and ticket are kept) and nothing is
 *    resolved. The next sync that links the same agent to the same computer restores it all without a new alert; a company-wide link that the sync does not
 *    restore by itself is offered as a suggestion that is already filled in.
 *
 * Safe to interrupt and to run again: the findings are hidden before the link is marked, a repeat run finds the unmarked links again and does the same.
 * Touches only Core-owned tables.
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
        $this->addColumn($database, 'security_wazuh_link', 'agent_name', "varchar(190) NOT NULL DEFAULT ''");
        $this->addColumn($database, 'security_wazuh_link', 'agent_registered', "varchar(40) NOT NULL DEFAULT ''");
        $this->addColumn($database, 'security_wazuh_link', 'suspended_at', 'datetime DEFAULT NULL');
        $this->addColumn($database, 'security_wazuh_link', 'missing_count', 'int(11) NOT NULL DEFAULT 0');
        $this->addColumn($database, 'security_wazuh_link', 'missing_since', 'datetime DEFAULT NULL');
        $this->addColumn($database, 'security_wazuh_link', 'suspended_reason', "varchar(20) NOT NULL DEFAULT ''");
        $this->addColumn($database, 'security_wazuh_sync_state', 'hold_reason', 'varchar(40) DEFAULT NULL');
        $this->addColumn($database, 'security_wazuh_sync_state', 'hold_since', 'datetime DEFAULT NULL');
        $this->addColumn($database, 'security_wazuh_sync_state', 'hold_count', 'int(11) NOT NULL DEFAULT 0');
        $this->addColumn($database, 'security_wazuh_sync_state', 'kinds_json', 'text DEFAULT NULL');
        $this->addColumn($database, 'security_wazuh_sync_state', 'waiting_count', 'int(11) NOT NULL DEFAULT 0');
        $this->addColumn($database, 'security_integration', 'row_version', 'int(11) NOT NULL DEFAULT 0');
        $this->addColumn($database, 'security_finding', 'suspended_at', 'datetime DEFAULT NULL');
        $this->addColumn($database, 'security_provider_health', 'failure_streak', 'int(11) NOT NULL DEFAULT 0');
        $this->addColumn($database, 'security_provider_health', 'window_started_at', 'datetime DEFAULT NULL');
        $this->addColumn($database, 'security_provider_health', 'window_failures', 'int(11) NOT NULL DEFAULT 0');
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
        $legacy = $database->fetchAll("SELECT client_id, agent_id, linked_at FROM security_wazuh_link WHERE connection_key = '' AND suspended_at IS NULL");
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
            // hide the findings first, then mark the link: stopped in between, a repeat run finds the link unmarked and does both again
            $database->execute(
                "UPDATE security_finding SET suspended_at = ? WHERE client_id = ? AND provider = 'wazuh' AND suspended_at IS NULL AND external_id IN (?, ?, ?)",
                [$now, $client, 'agent:' . $agent . ':vulnerability', 'agent:' . $agent . ':sca', 'agent:' . $agent . ':fim']
            );
            $database->execute("UPDATE security_wazuh_link SET suspended_at = ?, suspended_reason = 'migration' WHERE client_id = ? AND agent_id = ? AND connection_key = '' AND suspended_at IS NULL", [$now, $client, $agent]);
        }
    }
}
