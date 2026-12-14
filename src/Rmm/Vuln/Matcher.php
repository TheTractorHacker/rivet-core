<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln;

use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Rmm\Vuln\Version\Versions;

/**
 * Maps the current software inventory of a device (`rmm_device_software`) to advisories and keeps the findings table in step: a pure function of (software rows, advisory
 * cache, mute rules), so running it twice changes nothing. Matching is done once per distinct (ecosystem, package, version) and fanned out, never inline in a check-in.
 *
 * Coverage is explicit: a package is `covered` when its source and the device's OS map to an advisory ecosystem (Linux packages) or a Windows alias exists; everything else
 * is `uncovered`, which is "we say nothing", never "no vulnerabilities".
 *
 * Confidence: `high` for a Linux package matched by name in its own ecosystem with an exactly parsed version; `medium` for a Linux package whose version string the
 * comparator could only partly parse; `low` for every Windows alias (CPE) match and for any match whose installed version needed suffix stripping.
 *
 * @internal
 */
final class Matcher
{
    private const LINUX = ['dpkg', 'rpm', 'apk'];
    private const WINDOWS = ['registry', 'registry32', 'appx'];

    /** @var array<string,list<array<string,mixed>>> candidate advisories per "ecosystem|package" within this run */
    private array $candidates = [];
    /** @var array<string,list<array<string,mixed>>> evaluated matches per "ecosystem|package|version" within this run */
    private array $memo = [];
    private ?string $generation = null;

    public function __construct(private readonly Sql $sql, private readonly VulnStore $store, private readonly MuteRules $mutes, private readonly AliasTable $aliases, private readonly ?RmmSettings $settings = null)
    {
    }

    /** Forget what was cached for the run (the feed or the rules changed, or a long-running worker starts a new run). */
    public function reset(): void
    {
        $this->candidates = [];
        $this->memo = [];
        $this->generation = null;
        $this->mutes->refresh();
    }

    /**
     * Scan one device. Skips it (and says so) when neither its software, the feed nor the mute rules changed since the last scan.
     *
     * @return array{scanned:bool,reason:string,open:int,new:int,fixed:int,covered:int,uncovered:int}
     */
    public function scanDevice(int $deviceId, bool $force = false): array
    {
        $out = ['scanned' => false, 'reason' => '', 'open' => 0, 'new' => 0, 'fixed' => 0, 'covered' => 0, 'uncovered' => 0];
        $dev = $this->sql->one('SELECT device_id, client_id, os, os_version FROM endpoint_agent_devices WHERE device_id = ?', [$deviceId]);
        if ($dev === null) {
            $out['reason'] = 'no_device';

            return $out;
        }
        $this->generation ??= (string) $this->store->generation();
        $rows = $this->sql->all('SELECT software_key, name, source, version, publisher FROM rmm_device_software WHERE device_id = ? AND removed_at IS NULL ORDER BY software_key', [$deviceId]);
        $fp = sha1($this->generation . '|' . $this->mutes->fingerprint() . '|' . (string) $dev['os_version'] . '|' . implode(';', array_map(static fn (array $r): string => $r['software_key'] . '=' . $r['version'], $rows)));
        $state = $this->sql->one('SELECT fingerprint FROM rmm_vuln_device_state WHERE device_id = ?', [$deviceId]);
        if (!$force && $state !== null && hash_equals((string) $state['fingerprint'], $fp)) {
            $this->sql->run('UPDATE rmm_vuln_device_state SET last_scanned_at = ? WHERE device_id = ?', [$this->sql->utcNow(), $deviceId]);
            $out['reason'] = 'unchanged';

            return $out;
        }
        $client = (int) $dev['client_id'];
        $limit = (int) ($this->settings?->limits()['vuln_max_findings_per_device'] ?? RmmSettings::LIMIT_DEFAULTS_VULN['vuln_max_findings_per_device']);
        $covered = 0;
        $uncovered = 0;
        $uncoveredKeys = [];   // installed but not covered now (an unrecognised OS name, no alias): "we say nothing", so an earlier finding is left alone, never closed as fixed
        /** @var array<string,array<string,mixed>> $desired software_key|advisory => finding */
        $desired = [];
        foreach ($rows as $r) {
            $res = $this->resolve((string) $r['source'], (string) $dev['os_version'], (string) $r['name'], (string) $r['publisher']);
            $version = trim((string) $r['version']);
            if ($res === null || $version === '') {
                ++$uncovered;
                $uncoveredKeys[(string) $r['software_key']] = true;
                continue;
            }
            ++$covered;
            foreach ($this->matches($res['ecosystem'], $res['package'], $res['scheme'], $version) as $m) {
                $conf = $res['scheme'] === 'windows' ? 'low' : ($m['exact'] ? 'high' : 'medium');
                $desired[$r['software_key'] . '|' . $m['advisory_id']] = ['key' => (string) $r['software_key'], 'name' => (string) $r['name'], 'version' => $version, 'advisory_id' => $m['advisory_id'],
                    'fixed' => $m['fixed'], 'severity' => $m['severity'], 'exploited' => $m['exploited'], 'confidence' => $conf];
            }
        }
        $truncated = 0;
        $wanted = $desired;   // everything the scan found: a finding cut by the per device limit is not "fixed"
        if (count($desired) > $limit) {
            uasort($desired, static fn (array $a, array $b): int => [$b['exploited'], Severity::rank($b['severity'])] <=> [$a['exploited'], Severity::rank($a['severity'])]);
            $desired = array_slice($desired, 0, $limit, true);
            $truncated = 1;
        }
        $now = $this->sql->utcNow();
        $dayAgo = $this->sql->utcAt(-86400);
        $existing = [];
        foreach ($this->sql->all('SELECT id, software_key, advisory_id, installed_version, fixed_version, severity, confidence, exploited, status, mute_rule_id, last_seen_at FROM rmm_vuln_finding WHERE device_id = ?', [$deviceId]) as $e) {
            $existing[$e['software_key'] . '|' . $e['advisory_id']] = $e;
        }
        $counts = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'unknown' => 0];
        $exploitedOpen = 0;
        $this->sql->transaction(function () use ($deviceId, $client, $desired, $wanted, $uncoveredKeys, $existing, $now, $dayAgo, &$counts, &$exploitedOpen, &$out): void {
            foreach ($desired as $k => $f) {
                $mute = $this->mutes->match($deviceId, $client, $f['name'], $f['advisory_id']);
                $status = $mute === null ? 'open' : ($mute['kind'] === 'accepted_risk' ? 'accepted' : 'muted');
                $muteId = $mute['id'] ?? null;
                if ($status === 'open') {
                    $counts[$f['severity']] = ($counts[$f['severity']] ?? 0) + 1;
                    $exploitedOpen += $f['exploited'] ? 1 : 0;
                }
                $e = $existing[$k] ?? null;
                if ($e === null) {
                    $this->sql->run('INSERT INTO rmm_vuln_finding (device_id, software_key, advisory_id, software_name, installed_version, fixed_version, severity, confidence, exploited, status, mute_rule_id, first_seen_at, last_seen_at)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)', [$deviceId, $f['key'], $f['advisory_id'], mb_substr($f['name'], 0, 200), $f['version'], $f['fixed'], $f['severity'], $f['confidence'], $f['exploited'] ? 1 : 0, $status, $muteId, $now, $now]);
                    ++$out['new'];
                    continue;
                }
                $reopen = $e['status'] === 'fixed';
                $changed = $reopen || (string) $e['installed_version'] !== $f['version'] || (string) ($e['fixed_version'] ?? '') !== (string) ($f['fixed'] ?? '') || $e['severity'] !== $f['severity']
                    || $e['confidence'] !== $f['confidence'] || (int) $e['exploited'] !== ($f['exploited'] ? 1 : 0) || $e['status'] !== $status || (int) ($e['mute_rule_id'] ?? 0) !== (int) $muteId || (string) $e['last_seen_at'] < $dayAgo;
                if ($changed) {
                    $this->sql->run('UPDATE rmm_vuln_finding SET installed_version = ?, fixed_version = ?, severity = ?, confidence = ?, exploited = ?, status = ?, mute_rule_id = ?, last_seen_at = ?,
                        fixed_at = IF(? = 1, NULL, fixed_at), reopened = reopened + ? WHERE id = ?',
                        [$f['version'], $f['fixed'], $f['severity'], $f['confidence'], $f['exploited'] ? 1 : 0, $status, $muteId, $now, $reopen ? 1 : 0, $reopen ? 1 : 0, (int) $e['id']]);
                }
            }
            $gone = [];
            foreach ($existing as $k => $e) {
                if (!isset($wanted[$k]) && !isset($uncoveredKeys[(string) $e['software_key']]) && $e['status'] !== 'fixed') {
                    $gone[] = (int) $e['id'];
                }
            }
            foreach (array_chunk($gone, 500) as $ids) {
                $this->sql->run('UPDATE rmm_vuln_finding SET status = ?, fixed_at = ?, mute_rule_id = NULL WHERE id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')', array_merge(['fixed', $now], $ids));
            }
            $out['fixed'] = count($gone);
        });
        $this->sql->run('INSERT INTO rmm_vuln_device_state (device_id, last_scanned_at, fingerprint, open_critical, open_high, open_medium, open_low, open_unknown, exploited_open, covered, uncovered, truncated)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE last_scanned_at = VALUES(last_scanned_at), fingerprint = VALUES(fingerprint), open_critical = VALUES(open_critical), open_high = VALUES(open_high),
            open_medium = VALUES(open_medium), open_low = VALUES(open_low), open_unknown = VALUES(open_unknown), exploited_open = VALUES(exploited_open), covered = VALUES(covered), uncovered = VALUES(uncovered), truncated = VALUES(truncated)',
            [$deviceId, $now, $fp, $counts['critical'], $counts['high'], $counts['medium'], $counts['low'], $counts['unknown'], $exploitedOpen, $covered, $uncovered, $truncated]);
        $out['scanned'] = true;
        $out['reason'] = 'scanned';
        $out['open'] = array_sum($counts);
        $out['covered'] = $covered;
        $out['uncovered'] = $uncovered;

        return $out;
    }

    /** @return array{ecosystem:string,package:string,scheme:string}|null */
    private function resolve(string $source, string $osName, string $name, string $publisher): ?array
    {
        if (in_array($source, self::LINUX, true)) {
            $e = Ecosystem::resolve($source, $osName);

            return $e === null ? null : ['ecosystem' => $e['ecosystem'], 'package' => $name, 'scheme' => $e['scheme']];
        }
        if (in_array($source, self::WINDOWS, true)) {
            $pkg = $this->aliases->match($name, $publisher);

            return $pkg === null ? null : ['ecosystem' => Ecosystem::CPE, 'package' => $pkg, 'scheme' => 'windows'];
        }

        return null;   // snap, flatpak: not covered
    }

    /** @return list<array{advisory_id:string,fixed:?string,severity:string,exploited:bool,exact:bool}> */
    private function matches(string $ecosystem, string $package, string $scheme, string $version): array
    {
        $memoKey = $ecosystem . "\0" . $package . "\0" . $version;
        if (isset($this->memo[$memoKey])) {
            return $this->memo[$memoKey];
        }
        $ck = $ecosystem . "\0" . $package;
        $this->candidates[$ck] ??= $this->sql->all('SELECT af.advisory_id, af.ranges_json, af.scheme, a.severity, a.exploited FROM rmm_vuln_affected af JOIN rmm_vuln_advisory a ON a.advisory_id = af.advisory_id
            WHERE af.ecosystem = ? AND af.package_name = ? AND a.withdrawn_at IS NULL', [$ecosystem, $package]);
        $cmp = Versions::for($scheme);
        $exact = $cmp->isExact($version);
        $found = [];
        foreach ($this->candidates[$ck] as $c) {
            $spec = json_decode((string) $c['ranges_json'], true);
            if (!is_array($spec)) {
                continue;
            }
            $r = OsvRanges::evaluate($spec, $version, $cmp);
            if (!$r['affected']) {
                continue;
            }
            $prev = $found[$c['advisory_id']] ?? null;
            if ($prev === null || ($prev['fixed'] === null && $r['fixed'] !== null)) {
                $found[$c['advisory_id']] = ['advisory_id' => (string) $c['advisory_id'], 'fixed' => $r['fixed'], 'severity' => (string) $c['severity'], 'exploited' => (int) $c['exploited'] === 1, 'exact' => $exact];
            }
        }

        return $this->memo[$memoKey] = array_values($found);
    }
}
