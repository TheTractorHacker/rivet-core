<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh\Packages;

/**
 * One composite bucket of the vulnerability index as a stored row (one per package and installed version of one computer, never one per CVE). Strict: a bucket
 * that is not understood gives null and is skipped (it is then an incomplete read of that computer, not a package with nothing wrong).
 *
 * @internal
 */
final class PackageRows
{
    /** CVE ids kept per package and computer, worst score first; `cves_cut` says when there were more. */
    public const MAX_CVES = 25;

    /**
     * @param array<string,mixed> $b
     * @return array{name:string,type:string,version:string,cve_count:int,evaluating_count:int,unknown_count:int,cves:list<string>,cves_cut:bool,worst_severity:string,top_score:?float,fixed_version:?string,fix_state:string,fix_values:list<string>,detected_at:?string}|null
     */
    public static function fromBucket(array $b): ?array
    {
        $key = $b['key'] ?? null;
        if (!is_array($key) || !array_key_exists('name', $key)) {
            return null;
        }
        $docs = (int) ($b['doc_count'] ?? 0);
        if ($docs <= 0) {
            return null;
        }
        $rawName = $key['name'];
        $isOs = $rawName === null;
        if ($isOs) {
            // category OS: no package fields; one row per computer. A bucket with no package that is not an OS bucket is not shown as one.
            $cats = [];
            foreach (is_array($b['cat']['buckets'] ?? null) ? $b['cat']['buckets'] : [] as $c) {
                $cats[strtolower((string) ($c['key'] ?? ''))] = true;
            }
            if (!isset($cats['os'])) {
                return null;
            }
            $name = PackageText::OS_NAME;
            $type = PackageText::OS_TYPE;
            $version = '';
        } else {
            $name = PackageText::clean($rawName, PackageText::MAX_NAME);
            if ($name === '') {
                return null;
            }
            $type = strtolower(PackageText::clean($key['type'] ?? '', PackageText::MAX_TYPE));
            $version = PackageText::clean($key['version'] ?? '', PackageText::MAX_VERSION);
        }
        $worst = 'unknown';
        $unknown = 0;
        foreach (is_array($b['ok']['sev']['buckets'] ?? null) ? $b['ok']['sev']['buckets'] : [] as $s) {
            $sev = PackageText::severity($s['key'] ?? '');
            if ($sev === 'unknown') {
                $unknown += (int) ($s['doc_count'] ?? 0);
            } elseif (PackageText::rank($sev) > PackageText::rank($worst)) {
                $worst = $sev;
            }
        }
        $score = $b['ok']['score']['value'] ?? null;
        $cves = [];
        foreach (is_array($b['cves']['buckets'] ?? null) ? $b['cves']['buckets'] : [] as $c) {
            $id = PackageText::cveId($c['key'] ?? '');
            if ($id !== '') {
                $cves[] = $id;
            }
        }
        $count = max(count($cves), (int) ($b['cve_n']['value'] ?? 0));
        // fixed version: only when every row of the package says "Fixed in <version>" exactly
        $fixed = [];
        $fixedDocs = 0;
        foreach (is_array($b['cond']['buckets'] ?? null) ? $b['cond']['buckets'] : [] as $c) {
            $v = PackageText::fixedIn($c['key'] ?? null);
            if ($v !== null) {
                $fixed[$v] = true;
                $fixedDocs += (int) ($c['doc_count'] ?? 0);
            }
        }
        $values = array_slice(array_keys($fixed), 0, 10);
        $highest = null;
        $state = 'none';
        if ($fixed !== []) {
            $highest = $fixedDocs >= $docs ? PackageText::highest($type, array_map('strval', array_keys($fixed))) : null;
            $state = $highest !== null ? 'known' : 'partial';
        }
        $seen = $b['seen']['value_as_string'] ?? null;
        $at = null;
        if (is_string($seen)) {
            $t = strtotime($seen);
            $at = $t === false ? null : gmdate('Y-m-d H:i:s', $t);
        }

        return [
            'name' => $name, 'type' => $type, 'version' => $version,
            'cve_count' => $count, 'evaluating_count' => (int) ($b['evaluating']['doc_count'] ?? 0), 'unknown_count' => $unknown,
            'cves' => $cves, 'cves_cut' => $count > count($cves),
            'worst_severity' => $worst, 'top_score' => is_numeric($score) ? round(max(0.0, min(10.0, (float) $score)), 1) : null,
            'fixed_version' => $highest, 'fix_state' => $state, 'fix_values' => $state === 'known' ? [] : $values, 'detected_at' => $at,
        ];
    }
}
