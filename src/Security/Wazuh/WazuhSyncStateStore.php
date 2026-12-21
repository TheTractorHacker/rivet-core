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
     * @return array{last_attempt_at:string,last_success_at:?string,agents_total:?int,agents_matched:?int,agents_ambiguous:?int,agents_unmatched:?int,findings_read:?int,last_error:?string}|null
     */
    public function get(int $scope): ?array
    {
        $r = $this->sql->one('SELECT last_attempt_at, last_success_at, agents_total, agents_matched, agents_ambiguous, agents_unmatched, findings_read, last_error FROM security_wazuh_sync_state WHERE client_id = ?', [$scope]);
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
        ];
    }

    /** How many agents are linked to this client's devices. */
    public function linkedCount(int $clientId): int
    {
        return (int) $this->sql->val('SELECT COUNT(*) FROM security_wazuh_link WHERE client_id = ?', [$clientId]);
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
