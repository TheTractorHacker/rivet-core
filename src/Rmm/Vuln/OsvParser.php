<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln;

/**
 * One OSV record (https://ossf.github.io/osv-schema/) to the rows the cache stores. Never throws: a record it cannot use is null. Only package ecosystems
 * with a known version scheme are kept; everything else in the record (git ranges, unknown ecosystems) is ignored, not guessed at.
 *
 * Accepts the extension this project defines for application (Windows) advisories: `affected[].package.ecosystem` `CPE` and a `vendor:product` name, ranges of
 * type ECOSYSTEM. That is how an NVD conversion enters through an offline bundle.
 *
 * @internal
 */
final class OsvParser
{
    /** A record with more affected packages, or a range with more events, is cut (a hostile or broken feed must not make one record huge). */
    private const MAX_AFFECTED = 2000;
    private const MAX_EVENTS = 500;

    /**
     * @param array<string,mixed> $doc
     * @return array{id:string,summary:string,severity:string,cvss:?float,published:?string,modified:?string,withdrawn:?string,cves:list<string>,
     *     affected:list<array{ecosystem:string,package:string,scheme:string,spec:array<string,mixed>,fixed:?string,no_fix:bool}>}|null
     */
    public static function parse(array $doc): ?array
    {
        $id = $doc['id'] ?? null;
        if (!is_string($id) || preg_match('/^[A-Za-z0-9][A-Za-z0-9:._-]{0,63}$/D', $id) !== 1) {
            return null;
        }
        $cves = [];
        foreach (array_merge([$id], is_array($doc['aliases'] ?? null) ? $doc['aliases'] : [], is_array($doc['upstream'] ?? null) ? $doc['upstream'] : []) as $a) {
            if (is_string($a) && preg_match('/^CVE-\d{4}-\d{4,9}$/D', $a) === 1) {
                $cves[$a] = $a;
            }
        }
        $score = null;
        $word = null;
        foreach (is_array($doc['severity'] ?? null) ? $doc['severity'] : [] as $s) {
            if (is_array($s) && ($s['type'] ?? '') === 'CVSS_V3' && is_string($s['score'] ?? null)) {
                $score = Severity::cvss3($s['score']);
            }
        }
        $ds = $doc['database_specific'] ?? null;
        if (is_array($ds) && is_string($ds['severity'] ?? null)) {
            $word = Severity::fromWord($ds['severity']);
        }
        $severity = $score !== null ? Severity::fromScore($score) : ($word ?? 'unknown');
        $affected = [];
        foreach (array_slice(is_array($doc['affected'] ?? null) ? $doc['affected'] : [], 0, self::MAX_AFFECTED) as $a) {
            $pkg = is_array($a) ? ($a['package'] ?? null) : null;
            if (!is_array($pkg) || !is_string($pkg['ecosystem'] ?? null) || !is_string($pkg['name'] ?? null) || $pkg['name'] === '' || strlen($pkg['name']) > 200) {
                continue;
            }
            $eco = $pkg['ecosystem'];
            $scheme = Ecosystem::scheme($eco);
            if ($scheme === null || strlen($eco) > 64) {
                continue;
            }
            $ranges = [];
            $fixed = [];
            foreach (is_array($a['ranges'] ?? null) ? $a['ranges'] : [] as $r) {
                if (!is_array($r) || !in_array($r['type'] ?? '', ['ECOSYSTEM', 'SEMVER'], true) || !is_array($r['events'] ?? null)) {
                    continue;
                }
                $events = [];
                foreach (array_slice($r['events'], 0, self::MAX_EVENTS) as $e) {
                    if (!is_array($e)) {
                        continue;
                    }
                    foreach (['introduced', 'fixed', 'last_affected', 'limit'] as $k) {
                        if (isset($e[$k]) && is_string($e[$k]) && $e[$k] !== '' && strlen($e[$k]) <= 100) {
                            $events[] = [$k => $e[$k]];
                            if ($k === 'fixed') {
                                $fixed[] = $e[$k];
                            }
                        }
                    }
                }
                if ($events !== []) {
                    $ranges[] = ['events' => $events];
                }
            }
            $versions = array_values(array_filter(is_array($a['versions'] ?? null) ? $a['versions'] : [], static fn ($v): bool => is_string($v) && $v !== '' && strlen($v) <= 100));
            if ($ranges === [] && $versions === []) {
                continue;
            }
            $cmp = Version\Versions::for($scheme);
            usort($fixed, static fn (string $x, string $y): int => $cmp->compare($x, $y));
            $affected[] = ['ecosystem' => $eco, 'package' => $pkg['name'], 'scheme' => $scheme, 'spec' => ['ranges' => $ranges, 'versions' => $versions],
                'fixed' => $fixed[0] ?? null, 'no_fix' => $fixed === []];
        }
        if ($affected === [] && !isset($doc['withdrawn'])) {
            return null;
        }
        $summary = is_string($doc['summary'] ?? null) && $doc['summary'] !== '' ? $doc['summary'] : (is_string($doc['details'] ?? null) ? strtok($doc['details'], "\n") : '');

        return ['id' => $id, 'summary' => mb_substr((string) $summary, 0, 500), 'severity' => $severity, 'cvss' => $score,
            'published' => self::date($doc['published'] ?? null), 'modified' => self::date($doc['modified'] ?? null), 'withdrawn' => self::date($doc['withdrawn'] ?? null),
            'cves' => array_values($cves), 'affected' => $affected];
    }

    private static function date(mixed $v): ?string
    {
        if (!is_string($v) || $v === '') {
            return null;
        }
        try {
            return (new \DateTimeImmutable($v))->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s');
        } catch (\Throwable) {
            return null;
        }
    }
}
