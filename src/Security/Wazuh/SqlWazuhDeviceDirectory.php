<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Rmm\Support\Sql;

/**
 * The {@see WazuhDeviceDirectory} Core wires by default: the client's enrolled endpoint devices (not revoked, retired or RivetPanel devices; host name and last
 * address) and the links in `security_wazuh_link` (migration 0071). Every statement filters on `client_id`; `link()` refuses a device of another client.
 *
 * @api
 */
final class SqlWazuhDeviceDirectory implements WazuhDeviceDirectory
{
    public function __construct(private readonly Sql $sql)
    {
    }

    public function candidates(int $clientId): array
    {
        $out = [];
        foreach ($this->sql->all("SELECT device_id, hostname, last_ip FROM endpoint_agent_devices WHERE client_id = ? AND revoked_at IS NULL AND retired_at IS NULL AND link_state <> 'panel' AND hostname <> '' ORDER BY device_id LIMIT 5000", [$clientId]) as $r) {
            $ip = trim((string) ($r['last_ip'] ?? ''));
            $out[] = new WazuhDeviceCandidate((int) $r['device_id'], (string) $r['hostname'], $ip === '' ? [] : [$ip]);
        }

        return $out;
    }

    public function links(int $clientId): array
    {
        $out = [];
        foreach ($this->sql->all('SELECT agent_id, device_id FROM security_wazuh_link WHERE client_id = ?', [$clientId]) as $r) {
            $out[(string) $r['agent_id']] = (int) $r['device_id'];
        }

        return $out;
    }

    public function link(int $clientId, int $deviceId, string $agentId): void
    {
        if ($this->sql->val('SELECT device_id FROM endpoint_agent_devices WHERE device_id = ? AND client_id = ?', [$deviceId, $clientId]) === null) {
            throw new \InvalidArgumentException('That device does not belong to this client.');
        }
        $this->sql->run('INSERT IGNORE INTO security_wazuh_link (client_id, agent_id, device_id, linked_at) VALUES (?, ?, ?, ?)', [$clientId, mb_substr($agentId, 0, 64), $deviceId, $this->sql->utcNow()]);
    }
}
