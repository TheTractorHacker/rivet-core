<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Rmm\Support\Sql;

/**
 * The result of the last Wazuh sync, one row per Wazuh connection in `security_wazuh_sync_state` (migration 0073). The key is the connection's scope: client id 0
 * ({@see \RivetCore\Security\SecurityIntegrationStore::GLOBAL_CLIENT_ID}) for the company-wide connection, otherwise the client that owns the connection. Each
 * agent of a manager is counted once, however many clients a company-wide connection serves.
 *
 * Writing never throws: a failure to write this row must not break the sync, so it is logged by class name only and swallowed. A failed run changes
 * `last_attempt_at` and `last_error` and keeps the counts and `last_success_at` of the last success. `last_error` is cut to a short sentence with every address removed
 * ({@see safeMessage()}). This class does no authorization; {@see WazuhManagement::syncState()} is the checked read.
 *
 * @api
 */
final class WazuhSyncStateStore
{
    public const MAX_ERROR_LENGTH = 200;

    public function __construct(private readonly Sql $sql)
    {
    }

    /**
     * A sync read and matched the agents. `$findingsRead` null keeps the previous value (the findings were not read in this run). `$error` is a non-fatal note
     * (for example a degraded health answer) and is stored sanitized; null clears it.
     */
    public function recordSuccess(int $scope, int $total, int $matched, int $ambiguous, int $unmatched, ?int $findingsRead = null, ?string $error = null): void
    {
        try {
            $now = $this->sql->utcNow();
            $this->sql->run(
                'INSERT INTO security_wazuh_sync_state (client_id, last_attempt_at, last_success_at, agents_total, agents_matched, agents_ambiguous, agents_unmatched, findings_read, last_error) '
                . 'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE last_attempt_at = VALUES(last_attempt_at), last_success_at = VALUES(last_success_at), '
                . 'agents_total = VALUES(agents_total), agents_matched = VALUES(agents_matched), agents_ambiguous = VALUES(agents_ambiguous), agents_unmatched = VALUES(agents_unmatched), '
                . ($findingsRead === null ? '' : 'findings_read = VALUES(findings_read), ') . 'last_error = VALUES(last_error)',
                [$scope, $now, $now, max(0, $total), max(0, $matched), max(0, $ambiguous), max(0, $unmatched), max(0, (int) $findingsRead), $error === null ? null : self::safeMessage($error)],
            );
        } catch (\Throwable $e) {
            error_log('security wazuh sync state: ' . get_class($e));   // the class only
        }
    }

    /** A sync failed: only the attempt time and the error change; the counts and the last success stay. */
    public function recordFailure(int $scope, string $error): void
    {
        try {
            $now = $this->sql->utcNow();
            $this->sql->run(
                'INSERT INTO security_wazuh_sync_state (client_id, last_attempt_at, last_success_at, last_error) VALUES (?, ?, NULL, ?) '
                . 'ON DUPLICATE KEY UPDATE last_attempt_at = VALUES(last_attempt_at), last_error = VALUES(last_error)',
                [$scope, $now, self::safeMessage($error)],
            );
        } catch (\Throwable $e) {
            error_log('security wazuh sync state: ' . get_class($e));
        }
    }

    /**
     * The stored row of one scope, or null. Counts are null until a sync has succeeded.
     *
     * @return array{last_attempt_at:string,last_success_at:?string,agents_total:?int,agents_matched:?int,agents_ambiguous:?int,agents_unmatched:?int,findings_read:?int,last_error:?string,kinds:?array<string,string>,hold:?array{reason:string,since:string,count:int}}|null
     */
    public function get(int $scope): ?array
    {
        $r = $this->sql->one('SELECT last_attempt_at, last_success_at, agents_total, agents_matched, agents_ambiguous, agents_unmatched, findings_read, last_error, kinds_json, hold_reason, hold_since, hold_count FROM security_wazuh_sync_state WHERE client_id = ?', [$scope]);
        if ($r === null) {
            return null;
        }
        $ok = $r['last_success_at'] !== null;
        $n = static fn (string $k): ?int => $ok ? (int) $r[$k] : null;

        return [
            'last_attempt_at' => self::iso((string) $r['last_attempt_at']),
            'last_success_at' => $ok ? self::iso((string) $r['last_success_at']) : null,
            'agents_total' => $n('agents_total'),
            'agents_matched' => $n('agents_matched'),
            'agents_ambiguous' => $n('agents_ambiguous'),
            'agents_unmatched' => $n('agents_unmatched'),
            'findings_read' => $n('findings_read'),
            'last_error' => $r['last_error'] === null ? null : (string) $r['last_error'],
            'kinds' => is_string($r['kinds_json'] ?? null) && is_array($k = json_decode((string) $r['kinds_json'], true)) ? $k : null,
            'hold' => (string) ($r['hold_reason'] ?? '') === '' ? null : ['reason' => (string) $r['hold_reason'], 'since' => self::iso((string) $r['hold_since']), 'count' => (int) $r['hold_count']],
        ];
    }

    /** How many agents are linked to this client's devices and present (a suspended link, or one whose agent is missing, is not counted). */
    public function linkedCount(int $clientId): int
    {
        return (int) $this->sql->val('SELECT COUNT(*) FROM security_wazuh_link WHERE client_id = ? AND suspended_at IS NULL AND missing_count = 0', [$clientId]);
    }

    /**
     * What is not shown or not covered for these clients: `hidden_links` (suspended, waiting for a person), `findings_hidden` (open findings behind them, the ones the overview's `open_total` would count if they were shown) and
     * `missing_agents` (linked agents that the manager did not list in the last complete read).
     *
     * @param list<int> $clients
     * @return array{hidden_links:int,findings_hidden:int,missing_agents:int}
     */
    public function hiddenCounts(array $clients): array
    {
        return self::counts($this->sql, $clients);
    }

    /**
     * @param list<int> $clients
     * @return array{hidden_links:int,findings_hidden:int,missing_agents:int}
     */
    public static function counts(Sql $sql, array $clients): array
    {
        if ($clients === []) {
            return ['hidden_links' => 0, 'findings_hidden' => 0, 'missing_agents' => 0];
        }
        $in = implode(',', array_fill(0, count($clients), '?'));

        return [
            'hidden_links' => (int) $sql->val("SELECT COUNT(*) FROM security_wazuh_link WHERE client_id IN ($in) AND suspended_at IS NOT NULL", $clients),
            'findings_hidden' => (int) $sql->val("SELECT COUNT(*) FROM security_finding WHERE client_id IN ($in) AND suspended_at IS NOT NULL AND status = 'open'", $clients),
            'missing_agents' => (int) $sql->val("SELECT COUNT(*) FROM security_wazuh_link WHERE client_id IN ($in) AND suspended_at IS NULL AND missing_count > 0", $clients),
        ];
    }

    /** @return array{reason:string,since:string,count:int}|null why the connection is held (many links changed at once), or null */
    public function hold(int $scope): ?array
    {
        try {
            $r = $this->sql->one('SELECT hold_reason, hold_since, hold_count FROM security_wazuh_sync_state WHERE client_id = ?', [$scope]);
        } catch (\Throwable $e) {
            error_log('security wazuh sync state: ' . get_class($e));

            return null;   // the row cannot be read: the sync goes on as if nothing were held
        }
        if ($r === null || (string) ($r['hold_reason'] ?? '') === '') {
            return null;
        }

        return ['reason' => (string) $r['hold_reason'], 'since' => self::iso((string) $r['hold_since']), 'count' => (int) $r['hold_count']];
    }

    /** Holds the connection. @return bool true when it was not held before (the one time to tell the administrator) */
    public function setHold(int $scope, string $reason, int $count): bool
    {
        $was = $this->hold($scope) !== null;
        try {
            $now = $this->sql->utcNow();
            $this->sql->run(
                'INSERT INTO security_wazuh_sync_state (client_id, last_attempt_at, hold_reason, hold_since, hold_count) VALUES (?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE hold_reason = VALUES(hold_reason), hold_count = VALUES(hold_count), hold_since = IF(hold_since IS NULL, VALUES(hold_since), hold_since)',
                [$scope, $now, $reason, $now, $count]
            );
        } catch (\Throwable $e) {
            error_log('security wazuh sync state: ' . get_class($e));
        }

        return !$was;
    }

    public function clearHold(int $scope): void
    {
        try {
            $this->sql->run('UPDATE security_wazuh_sync_state SET hold_reason = NULL, hold_since = NULL, hold_count = 0 WHERE client_id = ?', [$scope]);
        } catch (\Throwable $e) {
            error_log('security wazuh sync state: ' . get_class($e));
        }
    }

    /** How many linked agents the last run for this row did not read, because the manager lists another computer under their id (they wait for a run of the whole connection). */
    public function waiting(int $row): int
    {
        try {
            return (int) $this->sql->val('SELECT waiting_count FROM security_wazuh_sync_state WHERE client_id = ?', [$row]);
        } catch (\Throwable) {
            return 0;
        }
    }

    public function setWaiting(int $row, int $count): void
    {
        try {
            if ($count <= 0) {
                $this->sql->run('UPDATE security_wazuh_sync_state SET waiting_count = 0 WHERE client_id = ?', [$row]);

                return;
            }
            $this->sql->run('INSERT INTO security_wazuh_sync_state (client_id, last_attempt_at, waiting_count) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE waiting_count = VALUES(waiting_count)', [$row, $this->sql->utcNow(), $count]);
        } catch (\Throwable $e) {
            error_log('security wazuh sync state: ' . get_class($e));
        }
    }

    /** @param array<string,string> $kinds kind => `ok`, or why it was not read or not resolved (`index_missing`, `read_failed`, `manager_degraded`) */
    public function recordKinds(int $scope, array $kinds): void
    {
        try {
            $this->sql->run('UPDATE security_wazuh_sync_state SET kinds_json = ? WHERE client_id = ?', [(string) json_encode($kinds), $scope]);
        } catch (\Throwable $e) {
            error_log('security wazuh sync state: ' . get_class($e));
        }
    }

    /**
     * One short, single-line sentence that is safe to store and show: addresses (anything with a scheme, with or without user info), user info, long
     * secret-looking tokens and the "N of M agents active" sentence (manager-wide numbers) are removed, white space is collapsed, the length is capped.
     */
    public static function safeMessage(string $message): string
    {
        $m = (string) preg_replace('#[A-Za-z][A-Za-z0-9+.\-]*://\S*#', '[address]', $message);
        $m = (string) preg_replace('#\S+@\S+#', '[address]', $m);
        $m = (string) preg_replace('/\b\d+ of \d+ agents active\./', '', $m);
        $m = (string) preg_replace('/\b[A-Za-z0-9_\-+\/=.]{32,}\b/', '[removed]', $m);
        $m = trim((string) preg_replace('/\s+/u', ' ', $m));
        if (mb_strlen($m) > self::MAX_ERROR_LENGTH) {
            $m = rtrim(mb_substr($m, 0, self::MAX_ERROR_LENGTH - 3)) . '...';
        }

        return $m === '' ? 'The Wazuh sync failed.' : $m;
    }

    private static function iso(string $utc): string
    {
        return (new \DateTimeImmutable($utc, new \DateTimeZone('UTC')))->format('Y-m-d\TH:i:s\Z');
    }
}
