<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln;

use RivetCore\Rmm\Support\Sql;

/**
 * The feed cache: advisories, their affected packages, CVE aliases, the KEV catalogue and the per source sync state. Everything here is derived data
 * that can be rebuilt from the feeds. Writes are idempotent: loading the same record twice changes nothing.
 *
 * @internal
 */
final class VulnStore
{
    public function __construct(private readonly Sql $sql)
    {
    }

    /**
     * @param array<string,mixed> $adv the output of {@see OsvParser::parse()}
     * @return bool true when the cache changed (a new or newer record)
     */
    public function upsertAdvisory(array $adv, string $source = 'osv'): bool
    {
        $existing = $this->sql->one('SELECT modified_at FROM rmm_vuln_advisory WHERE advisory_id = ?', [$adv['id']]);
        if ($existing !== null && $adv['modified'] !== null && $existing['modified_at'] !== null && (string) $existing['modified_at'] >= $adv['modified']) {
            return false;
        }
        $now = $this->sql->utcNow();
        $this->sql->transaction(function () use ($adv, $source, $now): void {
            $this->sql->run('INSERT INTO rmm_vuln_advisory (advisory_id, source, summary, severity, cvss, published_at, modified_at, withdrawn_at, exploited, loaded_at) VALUES (?,?,?,?,?,?,?,?,0,?)
                ON DUPLICATE KEY UPDATE source = VALUES(source), summary = VALUES(summary), severity = VALUES(severity), cvss = VALUES(cvss), published_at = VALUES(published_at),
                modified_at = VALUES(modified_at), withdrawn_at = VALUES(withdrawn_at), loaded_at = VALUES(loaded_at)',
                [$adv['id'], $source, $adv['summary'], $adv['severity'], $adv['cvss'], $adv['published'], $adv['modified'], $adv['withdrawn'], $now]);
            $this->sql->run('DELETE FROM rmm_vuln_affected WHERE advisory_id = ?', [$adv['id']]);
            $this->sql->run('DELETE FROM rmm_vuln_cve WHERE advisory_id = ?', [$adv['id']]);
            foreach ($adv['affected'] as $a) {
                $this->sql->run('INSERT INTO rmm_vuln_affected (advisory_id, ecosystem, package_name, scheme, ranges_json, fixed_version, no_fix) VALUES (?,?,?,?,?,?,?)',
                    [$adv['id'], $a['ecosystem'], $a['package'], $a['scheme'], json_encode($a['spec'], JSON_THROW_ON_ERROR), $a['fixed'], $a['no_fix'] ? 1 : 0]);
            }
            foreach ($adv['cves'] as $cve) {
                $this->sql->run('INSERT IGNORE INTO rmm_vuln_cve (advisory_id, cve_id) VALUES (?,?)', [$adv['id'], $cve]);
            }
        });

        return true;
    }

    /**
     * Replace the KEV catalogue with the given entries (the file is the whole catalogue every time).
     *
     * @param list<array{cve:string,added:?string,due:?string,ransomware:bool}> $entries
     */
    public function replaceKev(array $entries): int
    {
        $this->sql->transaction(function () use ($entries): void {
            $this->sql->run('DELETE FROM rmm_vuln_kev');
            foreach (array_chunk($entries, 200) as $chunk) {
                $ph = implode(',', array_fill(0, count($chunk), '(?,?,?,?)'));
                $p = [];
                foreach ($chunk as $e) {
                    array_push($p, $e['cve'], $e['added'], $e['due'], $e['ransomware'] ? 1 : 0);
                }
                $this->sql->run("INSERT IGNORE INTO rmm_vuln_kev (cve_id, added_at, due_at, ransomware) VALUES $ph", $p);
            }
        });
        $this->refreshExploited();

        return count($entries);
    }

    /** Recompute the `exploited` flag of every advisory from the KEV catalogue and its CVE aliases. Only rows whose flag changes are written. */
    public function refreshExploited(): int
    {
        $on = $this->sql->run('UPDATE rmm_vuln_advisory a SET a.exploited = 1 WHERE a.exploited = 0 AND EXISTS (SELECT 1 FROM rmm_vuln_cve c JOIN rmm_vuln_kev k ON k.cve_id = c.cve_id WHERE c.advisory_id = a.advisory_id)');
        $off = $this->sql->run('UPDATE rmm_vuln_advisory a SET a.exploited = 0 WHERE a.exploited = 1 AND NOT EXISTS (SELECT 1 FROM rmm_vuln_cve c JOIN rmm_vuln_kev k ON k.cve_id = c.cve_id WHERE c.advisory_id = a.advisory_id)');

        return $on + $off;
    }

    /** @return array<string,mixed>|null */
    public function state(string $source, string $scope): ?array
    {
        return $this->sql->one('SELECT * FROM rmm_vuln_feed_state WHERE source = ? AND scope = ?', [$source, $scope]);
    }

    /** @return list<array<string,mixed>> */
    public function states(): array
    {
        return $this->sql->all('SELECT * FROM rmm_vuln_feed_state ORDER BY source, scope');
    }

    public function recordAttempt(string $source, string $scope, ?string $error): void
    {
        $this->sql->run('INSERT INTO rmm_vuln_feed_state (source, scope, last_attempt_at, last_error) VALUES (?,?,?,?)
            ON DUPLICATE KEY UPDATE last_attempt_at = VALUES(last_attempt_at), last_error = VALUES(last_error)', [$source, $scope, $this->sql->utcNow(), $error === null ? null : mb_substr($error, 0, 300)]);
    }

    public function recordSuccess(string $source, string $scope, ?string $etag, int $count): void
    {
        $now = $this->sql->utcNow();
        $this->sql->run('INSERT INTO rmm_vuln_feed_state (source, scope, etag, last_success_at, last_attempt_at, last_error, advisory_count) VALUES (?,?,?,?,?,NULL,?)
            ON DUPLICATE KEY UPDATE etag = VALUES(etag), last_success_at = VALUES(last_success_at), last_attempt_at = VALUES(last_attempt_at), last_error = NULL, advisory_count = VALUES(advisory_count)',
            [$source, $scope, $etag, $now, $now, $count]);
    }

    /** Call once after a load that changed the cache (a record, the KEV catalogue): device scans compare their earlier answer with {@see generation()}. */
    public function bumpGeneration(): void
    {
        $this->sql->run("INSERT INTO rmm_vuln_feed_state (source, scope, advisory_count) VALUES ('meta', 'generation', 1) ON DUPLICATE KEY UPDATE advisory_count = advisory_count + 1");
    }

    /** A number that changes whenever the cache gained or changed a record, so a device scan knows when its earlier answer may be out of date. */
    public function generation(): int
    {
        return (int) $this->sql->val("SELECT advisory_count FROM rmm_vuln_feed_state WHERE source = 'meta' AND scope = 'generation'");
    }
}
