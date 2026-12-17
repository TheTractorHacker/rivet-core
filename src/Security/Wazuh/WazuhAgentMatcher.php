<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/**
 * Maps Wazuh agents to existing devices, conservatively. A device is linked only when exactly one device has the agent's host name (case-insensitive,
 * trailing dot ignored) and no address contradicts it. A match by address alone, several devices with the name, a name match whose addresses point
 * at another device, or a device already linked to another agent is ambiguous and goes to the review list. No device is ever created.
 *
 * @api
 */
final class WazuhAgentMatcher
{
    /**
     * @param list<WazuhAgent> $agents
     * @param list<WazuhDeviceCandidate> $devices
     * @param array<string,int> $links existing agent id => device id
     */
    public static function match(array $agents, array $devices, array $links): WazuhSyncResult
    {
        $linked = [];
        $already = [];
        $ambiguous = [];
        $unmatched = [];
        $takenDevices = array_flip(array_map('intval', array_values($links)));
        $byName = [];
        $byIp = [];
        foreach ($devices as $d) {
            $byName[self::norm($d->hostname)][] = $d->deviceId;
            foreach ($d->ips as $ip) {
                $byIp[strtolower(trim($ip))][] = $d->deviceId;
            }
        }
        foreach ($agents as $a) {
            if (isset($links[$a->id])) {
                $already[] = $a->id;
                continue;
            }
            $name = self::norm($a->name);
            $h = $name === '' ? [] : array_values(array_unique($byName[$name] ?? []));
            $i = [];
            foreach ([$a->ip, $a->registerIp] as $ip) {
                if ($ip !== null && self::usableIp($ip)) {
                    foreach ($byIp[strtolower($ip)] ?? [] as $dev) {
                        $i[$dev] = $dev;
                    }
                }
            }
            $i = array_values($i);
            if ($h === [] && $i === []) {
                $unmatched[$a->id] = $a->name;
                continue;
            }
            if (count($h) === 1 && ($i === [] || in_array($h[0], $i, true)) && !isset($takenDevices[$h[0]])) {
                $linked[$a->id] = $h[0];
                $takenDevices[$h[0]] = true;
                continue;
            }
            $cands = array_values(array_unique(array_merge($h, $i)));
            sort($cands);
            $ambiguous[$a->id] = $cands;
        }

        return new WazuhSyncResult($linked, $already, $ambiguous, $unmatched);
    }

    private static function norm(string $host): string
    {
        return strtolower(rtrim(trim($host), '.'));
    }

    private static function usableIp(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_RES_RANGE) !== false;
    }
}
