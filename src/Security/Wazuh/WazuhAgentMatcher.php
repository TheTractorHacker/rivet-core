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
     * @param array<string,true> $rejected pairs a person decided against (`"<agent id>|<device id>"`): never linked, never offered
     * @param array<string,true>|null $duplicateNames normalised agent names that several agents of the manager share (null: found in `$agents`; pass it when
     *                                                 matching one agent at a time). An agent with such a name is ambiguous, never linked.
     * @param list<int> $replaceable devices whose link is to an agent that is missing from the manager: a present agent that fits such a computer by the same
     *                               rules may take it over (the old link is replaced, see {@see WazuhLinkStore::link()})
     */
    public static function match(array $agents, array $devices, array $links, array $rejected = [], ?array $duplicateNames = null, array $replaceable = []): WazuhSyncResult
    {
        $duplicateNames ??= self::duplicateNames($agents);
        $linked = [];
        $already = [];
        $ambiguous = [];
        $unmatched = [];
        $takenDevices = array_diff_key(array_flip(array_map('intval', array_values($links))), array_flip($replaceable));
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
            $h = $name === '' ? [] : array_values(array_filter(array_unique($byName[$name] ?? []), static fn (int $dev): bool => !self::rejected($rejected, $a, $dev)));
            $i = [];
            foreach ([$a->ip, $a->registerIp] as $ip) {
                if ($ip !== null && self::usableIp($ip)) {
                    foreach ($byIp[strtolower($ip)] ?? [] as $dev) {
                        if (!self::rejected($rejected, $a, $dev)) {
                            $i[$dev] = $dev;
                        }
                    }
                }
            }
            $i = array_values($i);
            if ($h === [] && $i === []) {
                $unmatched[$a->id] = $a->name;
                continue;
            }
            if ($name !== '' && isset($duplicateNames[$name])) {
                // two agents of the manager with one name: which one is the computer cannot be told
                $cands = array_values(array_unique(array_merge($h, $i)));
                sort($cands);
                $ambiguous[$a->id] = $cands;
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

    /**
     * @param list<WazuhAgent> $agents
     * @return array<string,true> the normalised names that more than one agent has
     */
    public static function duplicateNames(array $agents): array
    {
        $count = [];
        foreach ($agents as $a) {
            $n = self::norm($a->name);
            if ($n !== '') {
                $count[$n] = ($count[$n] ?? 0) + 1;
            }
        }

        return array_map(static fn (int $_): bool => true, array_filter($count, static fn (int $c): bool => $c > 1));
    }

    /** @param array<string,true> $rejected */
    private static function rejected(array $rejected, WazuhAgent $a, int $device): bool
    {
        return isset($rejected[$a->id . '|' . $device]) || isset($rejected['name:' . self::norm($a->name) . '|' . $device]);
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
