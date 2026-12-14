<?php

declare(strict_types=1);

namespace RivetCore\Reporting\Feed;

use RivetCore\Audit\AuditService;
use RivetCore\Contracts\ClockInterface;
use RivetCore\Database\DatabaseInterface;
use RivetCore\Reporting\ReportingCatalog;
use RivetCore\Rmm\Http\ApiError;

/**
 * Scoped, expiring tokens for the reporting feed (#91 phase 3). A token is `rvrt_<12 hex selector>_<64 hex secret>` (256-bit secret). Only the SHA-256 digest of the
 * secret is stored, the secret is returned once by {@see create()} / {@see rotate()} and is never logged or audited. Lookup is by selector, comparison is constant time.
 *
 * Scope: a list of client ids (or null = every client) and a list of views (or null = every view the scope allows). A token can only be NARROWER than its creator:
 * pass the creator's visible clients as `$creatorClients` (null = the creator sees every client); a wider scope is refused. A token scoped to clients is never given an
 * unscoped view (`rpt_audit_events`, which has no client_id), whatever the request says.
 *
 * Failures of {@see authenticate()} are one generic 401 `invalid_token` (unknown, malformed, wrong secret), `revoked`, `expired`; the wrong-secret and unknown cases are
 * indistinguishable.
 *
 * @api
 */
final class ReportingTokens
{
    public const PREFIX = 'rvrt_';
    public const BEARER_RE = '/^Bearer\s+rvrt_([0-9a-f]{12})_([0-9a-f]{64})$/D';
    public const MAX_VALID_DAYS = 365;
    public const DEFAULT_RATE_PER_MIN = 60;
    public const MAX_RATE_PER_MIN = 600;
    public const MAX_CLIENTS = 500;

    public function __construct(
        private readonly DatabaseInterface $db,
        private readonly ClockInterface $clock,
        private readonly ?AuditService $audit = null,
    ) {
    }

    /**
     * @param list<int>|null $clients null = every client (only when the creator may see every client)
     * @param list<string>|null $views null = every view the scope allows
     * @param list<int>|null $creatorClients clients the creator may see; null = all
     * @return array{token_id:int, token:string, expires_at:string} the secret is in `token`, shown once
     * @throws \InvalidArgumentException a refused scope, label, lifetime or rate
     */
    public function create(string $label, ?array $clients, ?array $views, \DateTimeImmutable $expiresAt, ?int $createdBy, ?array $creatorClients = null, int $ratePerMin = self::DEFAULT_RATE_PER_MIN): array
    {
        $label = trim($label);
        if ($label === '' || mb_strlen($label) > 100) {
            throw new \InvalidArgumentException('A label of 1 to 100 characters is required.');
        }
        if ($ratePerMin < 1 || $ratePerMin > self::MAX_RATE_PER_MIN) {
            throw new \InvalidArgumentException('The rate must be between 1 and ' . self::MAX_RATE_PER_MIN . ' requests per minute.');
        }
        $now = $this->clock->now()->setTimezone(new \DateTimeZone('UTC'));
        $expiresAt = $expiresAt->setTimezone(new \DateTimeZone('UTC'));
        if ($expiresAt <= $now) {
            throw new \InvalidArgumentException('The expiry must be in the future.');
        }
        if ($expiresAt > $now->modify('+' . self::MAX_VALID_DAYS . ' days')) {
            throw new \InvalidArgumentException('A reporting token lives at most ' . self::MAX_VALID_DAYS . ' days.');
        }
        $clients = $clients === null ? null : self::cleanIds($clients);
        if ($clients !== null && ($clients === [] || count($clients) > self::MAX_CLIENTS)) {
            throw new \InvalidArgumentException('Give between 1 and ' . self::MAX_CLIENTS . ' clients, or null for every client.');
        }
        if ($creatorClients !== null) {
            $creatorClients = self::cleanIds($creatorClients);
            if ($clients === null || array_diff($clients, $creatorClients) !== []) {
                throw new \InvalidArgumentException('A token cannot reach clients its creator cannot see.');
            }
        }
        $views = $this->cleanViews($views, $clients !== null);

        $selector = bin2hex(random_bytes(6));
        $secret = bin2hex(random_bytes(32));
        $id = (int) $this->db->execute(
            'INSERT INTO rmm_reporting_tokens (token_selector, token_digest, label, scope_clients, scope_views, rate_per_min, expires_at, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [$selector, hash('sha256', $secret), $label, $clients === null ? null : json_encode($clients), $views === null ? null : json_encode($views), $ratePerMin, $expiresAt->format('Y-m-d H:i:s'), $createdBy, $now->format('Y-m-d H:i:s')],
        )->insertId;
        $this->audit?->log('reporting.token.created', $createdBy, 'reporting_token', $id, 'create', 'Reporting token created: ' . $label,
            ['label' => $label, 'clients' => $clients ?? 'all', 'views' => $views ?? 'all', 'expires_at' => $expiresAt->format('Y-m-d H:i:s'), 'rate_per_min' => $ratePerMin]);

        return ['token_id' => $id, 'token' => self::PREFIX . $selector . '_' . $secret, 'expires_at' => $expiresAt->format('Y-m-d H:i:s')];
    }

    /**
     * New secret, same scope, same expiry and label; the old secret stops working at once. A revoked or expired token cannot be rotated.
     *
     * @param list<int>|null $actorClients clients the actor may see; null = all
     * @return array{token_id:int, token:string, expires_at:string}
     */
    public function rotate(int $tokenId, ?int $actorUserId, ?array $actorClients = null): array
    {
        $row = $this->db->fetchOne('SELECT * FROM rmm_reporting_tokens WHERE token_id = ?', [$tokenId]);
        if ($row === null || $row['revoked_at'] !== null || strtotime((string) $row['expires_at'] . ' UTC') <= $this->clock->now()->getTimestamp()) {
            throw new \InvalidArgumentException('Only an active reporting token can be rotated.');
        }
        $this->assertActorMayManage($row, $actorClients);
        $secret = bin2hex(random_bytes(32));
        $this->db->execute('UPDATE rmm_reporting_tokens SET token_digest = ? WHERE token_id = ?', [hash('sha256', $secret), $tokenId]);
        $this->audit?->log('reporting.token.rotated', $actorUserId, 'reporting_token', $tokenId, 'rotate', 'Reporting token rotated: ' . $row['label'], ['label' => (string) $row['label']]);

        return ['token_id' => $tokenId, 'token' => self::PREFIX . $row['token_selector'] . '_' . $secret, 'expires_at' => (string) $row['expires_at']];
    }

    /**
     * Revokes (idempotent).
     *
     * @param list<int>|null $actorClients clients the actor may see; null = all
     * @return bool whether the token existed
     */
    public function revoke(int $tokenId, ?int $actorUserId, ?array $actorClients = null): bool
    {
        $row = $this->db->fetchOne('SELECT * FROM rmm_reporting_tokens WHERE token_id = ?', [$tokenId]);
        if ($row === null) {
            return false;
        }
        $this->assertActorMayManage($row, $actorClients);
        if ($row['revoked_at'] === null) {
            $this->db->execute('UPDATE rmm_reporting_tokens SET revoked_at = ? WHERE token_id = ? AND revoked_at IS NULL', [$this->now(), $tokenId]);
            $this->audit?->log('reporting.token.revoked', $actorUserId, 'reporting_token', $tokenId, 'revoke', 'Reporting token revoked: ' . $row['label'], ['label' => (string) $row['label']]);
        }

        return true;
    }

    /**
     * Tokens for an admin page (never the secret or the digest). With `$visibleClients` only tokens whose whole scope the actor can see are listed.
     *
     * @param list<int>|null $visibleClients null = every client
     * @return list<array<string,mixed>>
     */
    public function list(?array $visibleClients = null): array
    {
        $out = [];
        foreach ($this->db->fetchAll('SELECT token_id, token_selector, label, scope_clients, scope_views, rate_per_min, expires_at, created_by, created_at, last_used_at, revoked_at FROM rmm_reporting_tokens ORDER BY token_id DESC') as $r) {
            $clients = $r['scope_clients'] === null ? null : self::cleanIds((array) json_decode((string) $r['scope_clients'], true));
            if ($visibleClients !== null && ($clients === null || array_diff($clients, $visibleClients) !== [])) {
                continue;
            }
            $out[] = ['token_id' => (int) $r['token_id'], 'token_prefix' => self::PREFIX . $r['token_selector'], 'label' => (string) $r['label'], 'clients' => $clients,
                'views' => $r['scope_views'] === null ? null : array_values((array) json_decode((string) $r['scope_views'], true)), 'rate_per_min' => (int) $r['rate_per_min'],
                'expires_at' => (string) $r['expires_at'], 'created_by' => $r['created_by'] === null ? null : (int) $r['created_by'], 'created_at' => (string) $r['created_at'],
                'last_used_at' => $r['last_used_at'], 'revoked_at' => $r['revoked_at']];
        }

        return $out;
    }

    /** @throws ApiError 401 invalid_token | revoked | expired */
    public function authenticate(?string $authHeader): ReportingPrincipal
    {
        if ($authHeader === null || preg_match(self::BEARER_RE, $authHeader, $m) !== 1) {
            throw new ApiError(401, 'invalid_token', 'Invalid reporting token.');
        }
        $row = $this->db->fetchOne('SELECT * FROM rmm_reporting_tokens WHERE token_selector = ?', [$m[1]]);
        // Compare a digest even when the selector is unknown so both failures cost the same.
        $stored = $row === null ? str_repeat('0', 64) : (string) $row['token_digest'];
        if (!hash_equals($stored, hash('sha256', $m[2])) || $row === null) {
            throw new ApiError(401, 'invalid_token', 'Invalid reporting token.');
        }
        if ($row['revoked_at'] !== null) {
            throw new ApiError(401, 'revoked', 'This reporting token was revoked.');
        }
        if (strtotime((string) $row['expires_at'] . ' UTC') <= $this->clock->now()->getTimestamp()) {
            throw new ApiError(401, 'expired', 'This reporting token has expired.');
        }
        try {
            $clients = $row['scope_clients'] === null ? null : self::cleanIds((array) json_decode((string) $row['scope_clients'], true));
        } catch (\InvalidArgumentException) {
            $clients = [];   // a corrupt scope reads nothing
        }
        // A client-scoped token whose stored list is empty or corrupt reads nothing (fail closed), it never turns into "all".
        $views = $row['scope_views'] === null ? $this->defaultViews($clients !== null) : array_values(array_filter((array) json_decode((string) $row['scope_views'], true), 'is_string'));
        if ($clients !== null) {
            $views = array_values(array_filter($views, static fn (string $v): bool => self::scoped($v)));
        }

        return new ReportingPrincipal((int) $row['token_id'], (string) $row['label'], $clients, $views, (int) $row['rate_per_min']);
    }

    /** Stamps last_used_at (at most once a minute) and adds to the hour's aggregate; returns true when this is the first read of the token in this hour. */
    public function recordUse(int $tokenId, int $rows): bool
    {
        $now = $this->clock->now()->setTimezone(new \DateTimeZone('UTC'));
        $hour = $now->format('Y-m-d H:00:00');
        $this->db->execute('UPDATE rmm_reporting_tokens SET last_used_at = ? WHERE token_id = ? AND (last_used_at IS NULL OR last_used_at < ?)', [$now->format('Y-m-d H:i:s'), $tokenId, $now->modify('-60 seconds')->format('Y-m-d H:i:s')]);
        $first = $this->db->execute('INSERT IGNORE INTO rmm_reporting_token_usage (token_id, hour_start, requests, rows_returned) VALUES (?, ?, 1, ?)', [$tokenId, $hour, $rows])->affectedRows > 0;
        if (!$first) {
            $this->db->execute('UPDATE rmm_reporting_token_usage SET requests = requests + 1, rows_returned = rows_returned + ? WHERE token_id = ? AND hour_start = ?', [$rows, $tokenId, $hour]);
        }

        return $first;
    }

    /** One `reporting.feed.read` audit row for the token and hour of its first read (the counts are in the usage table). Never the secret. */
    public function auditFirstRead(ReportingPrincipal $p, string $view): void
    {
        $this->audit?->log('reporting.feed.read', null, 'reporting_token', $p->tokenId, 'read', 'Reporting feed used by token: ' . $p->label,
            ['label' => $p->label, 'first_view' => $view, 'clients' => $p->clients ?? 'all']);
    }

    // ---------------------------------------------------------------- internals

    /**
     * @param array<string,mixed> $row
     * @param list<int>|null $actorClients
     */
    private function assertActorMayManage(array $row, ?array $actorClients): void
    {
        if ($actorClients === null) {
            return;
        }
        $clients = $row['scope_clients'] === null ? null : self::cleanIds((array) json_decode((string) $row['scope_clients'], true));
        if ($clients === null || array_diff($clients, self::cleanIds($actorClients)) !== []) {
            throw new \InvalidArgumentException('That token reaches clients you cannot see.');
        }
    }

    private static function scoped(string $view): bool
    {
        try {
            return ReportingCatalog::get($view)->clientScoped;
        } catch (\InvalidArgumentException) {
            return false;
        }
    }

    /** @return list<string> */
    private function defaultViews(bool $clientScoped): array
    {
        $out = [];
        foreach (ReportingCatalog::views() as $v) {
            if (!$clientScoped || $v->clientScoped) {
                $out[] = $v->name;
            }
        }

        return $out;
    }

    /**
     * @param list<string>|null $views
     * @return list<string>|null
     */
    private function cleanViews(?array $views, bool $clientScopedToken): ?array
    {
        if ($views === null) {
            return null;
        }
        $out = [];
        foreach ($views as $name) {
            $v = ReportingCatalog::get($name);   // throws on an unknown name
            if ($clientScopedToken && !$v->clientScoped) {
                throw new \InvalidArgumentException($name . ' has no client_id and cannot be given to a client-scoped token.');
            }
            $out[$name] = $name;
        }
        if ($out === []) {
            throw new \InvalidArgumentException('Give at least one view, or null for every view.');
        }

        return array_values($out);
    }

    /**
     * @param array<mixed> $ids
     * @return list<int>
     */
    private static function cleanIds(array $ids): array
    {
        $out = [];
        foreach ($ids as $id) {
            if (!is_int($id) && !(is_string($id) && preg_match('/^[1-9]\d{0,9}$/D', $id) === 1)) {
                throw new \InvalidArgumentException('Client ids are positive integers.');
            }
            if ((int) $id < 1) {
                throw new \InvalidArgumentException('Client ids are positive integers.');
            }
            $out[(int) $id] = (int) $id;
        }
        sort($out);

        return $out;
    }

    private function now(): string
    {
        return $this->clock->now()->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s');
    }
}
