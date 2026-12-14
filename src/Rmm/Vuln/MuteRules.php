<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln;

use RivetCore\Rmm\Support\Sql;

/**
 * Mute (false positive) and accept-risk rules. A rule names an advisory, a software name, or both, applies to everything, one client or one device, always carries a
 * reason, and may expire. An accepted risk must expire within a year. A muted finding is never deleted: it stays in the data as `muted` or `accepted` and is shown apart.
 *
 * @internal
 */
final class MuteRules
{
    public const KINDS = ['false_positive', 'accepted_risk'];
    public const SCOPES = ['global', 'client', 'device'];
    public const MAX_ACCEPT_DAYS = 365;

    /** @var list<array<string,mixed>>|null */
    private ?array $active = null;

    public function __construct(private readonly Sql $sql)
    {
    }

    /**
     * @param array<string,mixed> $in scope, scope_id, advisory_id?, software_name?, kind, reason, expires_at? (UTC `Y-m-d H:i:s`)
     * @return array{0:?int,1:?string} [rule id, error]
     */
    public function create(array $in, int $userId): array
    {
        $scope = (string) ($in['scope'] ?? 'global');
        $kind = (string) ($in['kind'] ?? 'false_positive');
        $scopeId = (int) ($in['scope_id'] ?? 0);
        $adv = isset($in['advisory_id']) && is_string($in['advisory_id']) && trim($in['advisory_id']) !== '' ? trim($in['advisory_id']) : null;
        $sw = isset($in['software_name']) && is_string($in['software_name']) && trim($in['software_name']) !== '' ? trim($in['software_name']) : null;
        $reason = trim((string) ($in['reason'] ?? ''));
        $exp = $in['expires_at'] ?? null;
        if (!in_array($scope, self::SCOPES, true) || !in_array($kind, self::KINDS, true)) {
            return [null, 'The scope must be global, client or device and the kind false_positive or accepted_risk.'];
        }
        if (($scope === 'global') !== ($scopeId === 0) || $scopeId < 0) {
            return [null, 'A client or device rule needs its id; a global rule has none.'];
        }
        if ($adv === null && $sw === null) {
            return [null, 'A rule needs an advisory id, a software name, or both.'];
        }
        if (($adv !== null && preg_match('/^[A-Za-z0-9][A-Za-z0-9:._-]{0,63}$/D', $adv) !== 1) || ($sw !== null && mb_strlen($sw) > 200)) {
            return [null, 'The advisory id or the software name is not valid.'];
        }
        if ($reason === '' || mb_strlen($reason) > 500) {
            return [null, 'A reason of 1 to 500 characters is required.'];
        }
        $now = $this->sql->clock()->now();
        $expires = null;
        if ($exp !== null && $exp !== '') {
            $t = is_string($exp) ? \DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $exp, new \DateTimeZone('UTC')) : false;
            if ($t === false || $t <= $now) {
                return [null, 'The expiry must be a future UTC time (Y-m-d H:i:s).'];
            }
            $expires = $t->format('Y-m-d H:i:s');
        }
        if ($kind === 'accepted_risk' && ($expires === null || (new \DateTimeImmutable($expires, new \DateTimeZone('UTC'))) > $now->modify('+' . self::MAX_ACCEPT_DAYS . ' days'))) {
            return [null, 'An accepted risk must expire within ' . self::MAX_ACCEPT_DAYS . ' days.'];
        }
        $id = $this->sql->insert('INSERT INTO rmm_vuln_mute (scope, scope_id, advisory_id, software_name, kind, reason, created_by, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?)',
            [$scope, $scopeId, $adv, $sw, $kind, $reason, $userId, $this->sql->utcNow(), $expires]);
        $this->active = null;

        return [$id, null];
    }

    public function delete(int $id): bool
    {
        $n = $this->sql->run('DELETE FROM rmm_vuln_mute WHERE id = ?', [$id]);
        $this->active = null;

        return $n > 0;
    }

    /** @return list<array<string,mixed>> every rule, newest first, with whether it is still in force */
    public function all(): array
    {
        $now = $this->sql->utcNow();
        $out = [];
        foreach ($this->sql->all('SELECT * FROM rmm_vuln_mute ORDER BY id DESC') as $r) {
            $r['active'] = $r['expires_at'] === null || (string) $r['expires_at'] > $now;
            $out[] = $r;
        }

        return $out;
    }

    /** A short value that changes when the set of rules in force changes (created, deleted, expired). */
    public function fingerprint(): string
    {
        return sha1(implode(',', array_map(static fn (array $r): string => $r['id'] . ':' . $r['scope'] . $r['scope_id'], $this->active())));
    }

    /**
     * @return array{id:int,kind:string}|null the first rule in force that covers this finding
     */
    public function match(int $deviceId, int $clientId, string $softwareName, string $advisoryId): ?array
    {
        foreach ($this->active() as $r) {
            if (($r['scope'] === 'device' && (int) $r['scope_id'] !== $deviceId) || ($r['scope'] === 'client' && (int) $r['scope_id'] !== $clientId)) {
                continue;
            }
            if ($r['advisory_id'] !== null && !hash_equals(strtolower((string) $r['advisory_id']), strtolower($advisoryId))) {
                continue;
            }
            if ($r['software_name'] !== null && strtolower((string) $r['software_name']) !== strtolower($softwareName)) {
                continue;
            }

            return ['id' => (int) $r['id'], 'kind' => (string) $r['kind']];
        }

        return null;
    }

    /** @return list<array<string,mixed>> */
    private function active(): array
    {
        return $this->active ??= $this->sql->all('SELECT * FROM rmm_vuln_mute WHERE expires_at IS NULL OR expires_at > ? ORDER BY id', [$this->sql->utcNow()]);
    }

    /** Forget the cached rules (a long-running worker calls this between runs). */
    public function refresh(): void
    {
        $this->active = null;
    }
}
