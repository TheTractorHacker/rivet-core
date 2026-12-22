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
     * @param array<string,int> $links agent id => device id
     * @return array<string,string> agent id => sentence (only computers with a complete read; none for a computer without anything to update)
     */
    public function texts(int $clientId, array $links): array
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
            $rows = [];
            foreach ($this->sql->all("SELECT device_id, name, type, severity_rank FROM security_wazuh_package WHERE client_id = ? AND device_id IN ($in) ORDER BY severity_rank DESC, cve_count DESC, name", [$clientId, ...$chunk]) as $r) {
                $rows[(int) $r['device_id']][] = $r;
            }
            foreach ($read as $device => $_) {
                $list = $rows[$device] ?? [];
                if ($list === []) {
                    continue;
                }
                $out[(string) $byDevice[$device]] = self::sentence($list);
            }
        }

        return $out;
    }

    /**
     * @param list<array<string,mixed>> $rows worst first
     */
    public static function sentence(array $rows): string
    {
        $os = false;
        $apps = [];
        foreach ($rows as $r) {
            if ((string) $r['type'] === PackageText::OS_TYPE) {
                $os = true;
                continue;
            }
            $apps[(string) $r['name']] = max($apps[(string) $r['name']] ?? 0, (int) $r['severity_rank']);
        }
        arsort($apps);
        $n = count($apps);
        $critical = array_keys(array_filter($apps, static fn (int $rank): bool => $rank >= 4));
        $text = $n === 0 ? 'Operating system updates are missing' : $n . ($n === 1 ? ' app needs' : ' apps need') . ' updating';
        if ($n > 0 && $critical !== []) {
            $names = array_map(static fn (string $s): string => mb_substr($s, 0, self::NAME_LENGTH), array_slice($critical, 0, self::NAMES));
            $text .= ', ' . count($critical) . ' critical: ' . implode(', ', $names) . (count($critical) > self::NAMES ? ', ...' : '');
        } elseif ($n > 0) {
            $names = array_map(static fn (string $s): string => mb_substr($s, 0, self::NAME_LENGTH), array_slice(array_keys($apps), 0, self::NAMES));
            $text .= ': ' . implode(', ', $names) . ($n > self::NAMES ? ', ...' : '');
        }
        if ($os && $n > 0) {
            $text .= ' (and operating system updates)';
        }

        return $text;
    }
}
