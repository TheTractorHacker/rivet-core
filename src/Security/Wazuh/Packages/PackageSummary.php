<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh\Packages;

use RivetCore\Rmm\Support\Sql;

/**
 * The sentence of a computer's Wazuh vulnerability finding, from its stored package list: "12 apps need updating, 3 critical: Chrome, 7-Zip, Edge" instead of
 * the total number of CVEs. Names are the computer's own words: cleaned and cut (the page escapes them). A computer whose list was never read completely has no
 * sentence here and keeps the count of the index.
 *
 * @internal
 */
final class PackageSummary
{
    private const NAMES = 3;
    private const NAME_LENGTH = 40;

    public function __construct(private readonly Sql $sql)
    {
    }

    /**
     * The sentence is only an addition to a finding: without the stored lists (the files are new and migration 0081 has not run yet) there is none, and the findings are read
     * as before.
     *
     * @param array<string,int> $links agent id => device id
     * @return array<string,string> agent id => sentence (only computers with a complete read; none for a computer without anything to update)
     */
    public function texts(int $clientId, array $links): array
    {
        try {
            return $this->read($clientId, $links);
        } catch (\Throwable $e) {
            if ($e->getCode() !== 1146 && !str_contains($e->getMessage(), "doesn't exist")) {
                throw $e;
            }

            return [];
        }
    }

    /**
     * @param array<string,int> $links
     * @return array<string,string>
     */
    private function read(int $clientId, array $links): array
    {
        if ($links === []) {
            return [];
        }
        $byDevice = array_flip(array_map('intval', $links));
        $ids = array_keys($byDevice);
        $out = [];
        foreach (array_chunk($ids, 500) as $chunk) {
            $in = implode(',', array_fill(0, count($chunk), '?'));
            $read = [];
            foreach ($this->sql->all("SELECT device_id FROM security_wazuh_package_state WHERE client_id = ? AND read_at IS NOT NULL AND device_id IN ($in)", [$clientId, ...$chunk]) as $r) {
                $read[(int) $r['device_id']] = true;
            }
            if ($read === []) {
                continue;
            }
            // counts per computer in SQL, then at most a few names of each: memory does not grow with the number of packages
            $devices = array_keys($read);
            $in2 = implode(',', array_fill(0, count($devices), '?'));
            $counts = [];
            foreach ($this->sql->all("SELECT device_id, COUNT(*) n, SUM(r >= 4) crit FROM (SELECT device_id, name, MAX(severity_rank) r FROM security_wazuh_package WHERE client_id = ? AND type <> ? AND device_id IN ($in2) GROUP BY device_id, name) t GROUP BY device_id", [$clientId, PackageText::OS_TYPE, ...$devices]) as $r) {
                $counts[(int) $r['device_id']] = [(int) $r['n'], (int) $r['crit']];
            }
            $os = [];
            foreach ($this->sql->all("SELECT DISTINCT device_id FROM security_wazuh_package WHERE client_id = ? AND type = ? AND device_id IN ($in2)", [$clientId, PackageText::OS_TYPE, ...$devices]) as $r) {
                $os[(int) $r['device_id']] = true;
            }
            foreach ($devices as $device) {
                if (!isset($counts[$device]) && !isset($os[$device])) {
                    continue;
                }
                $top = $this->sql->all('SELECT name, MAX(severity_rank) r FROM security_wazuh_package WHERE client_id = ? AND device_id = ? AND type <> ? GROUP BY name ORDER BY r DESC, SUM(cve_count) DESC, name LIMIT ' . (self::NAMES + 1), [$clientId, $device, PackageText::OS_TYPE]);
                $out[(string) $byDevice[$device]] = self::sentenceOf($counts[$device][0] ?? 0, $counts[$device][1] ?? 0, $top, isset($os[$device]));
            }
        }

        return $out;
    }

    /**
     * @param list<array<string,mixed>> $top the worst apps first (at least the first {@see NAMES}), `name` and `r` (rank)
     */
    private static function sentenceOf(int $n, int $criticalCount, array $top, bool $os): string
    {
        $text = $n === 0 ? 'Operating system updates are missing' : $n . ($n === 1 ? ' app needs' : ' apps need') . ' updating';
        if ($n > 0 && $criticalCount > 0) {
            $crit = array_values(array_filter($top, static fn (array $r): bool => (int) $r['r'] >= 4));
            $names = array_map(static fn (array $r): string => mb_substr((string) $r['name'], 0, self::NAME_LENGTH), array_slice($crit, 0, self::NAMES));
            $text .= ', ' . $criticalCount . ' critical: ' . implode(', ', $names) . ($criticalCount > self::NAMES ? ', ...' : '');
        } elseif ($n > 0) {
            $names = array_map(static fn (array $r): string => mb_substr((string) $r['name'], 0, self::NAME_LENGTH), array_slice($top, 0, self::NAMES));
            $text .= ': ' . implode(', ', $names) . ($n > self::NAMES ? ', ...' : '');
        }
        if ($os && $n > 0) {
            $text .= ' (and operating system updates)';
        }

        return $text;
    }
}
