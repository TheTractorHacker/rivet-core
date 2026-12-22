<?php

declare(strict_types=1);

namespace RivetCore\Security;

use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Rmm\Support\Sql;

/**
 * Normalised findings (table `security_finding`), tenant-scoped: every statement filters on `client_id`. {@see record()} is for the sync (a provider adapter,
 * not a person; no ability check, no audit) and keeps the person's status unless the finding had been resolved and the provider reports it again, which reopens it.
 * {@see setStatus()} is a person's decision: it needs `security.manage` and is audited. Reads need `security.view`.
 *
 * @api
 */
final class SecurityFindingStore
{
    public const MAX_LIST = 500;

    private readonly SecurityAccess $access;

    public function __construct(
        private readonly Sql $sql,
        private readonly SecurityAudit $audit = new SecurityAudit(),
        ?AccessPolicyInterface $policy = null,
    ) {
        $this->access = new SecurityAccess($policy);
    }

    /** Inserts the finding or refreshes the existing one (same client, provider and external id). Returns its id. */
    public function record(SecurityFinding $f): int
    {
        if ($f->clientId <= 0 || preg_match(ProviderRegistry::TOKEN_RE, $f->provider) !== 1 || $f->externalId === '') {
            throw new \InvalidArgumentException('A finding needs a client, a provider token and an external id.');
        }
        $first = $f->firstSeen->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s');
        $last = $f->lastSeen->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s');
        $this->sql->run(
            'INSERT INTO security_finding (client_id, provider, external_id, device_id, severity, kind, title, ref_url, first_seen, last_seen, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) '
            . "ON DUPLICATE KEY UPDATE "
            // status first: an ignored finding that got worse is open again, and the comparison needs the severity it had (assignments run left to right)
            . "status = IF(status = 'resolved' OR (status = 'ignored' AND FIELD(VALUES(severity), 'info', 'low', 'medium', 'high', 'critical') > FIELD(severity, 'info', 'low', 'medium', 'high', 'critical')), 'open', status), "
            . "suspended_at = NULL, device_id = VALUES(device_id), severity = VALUES(severity), kind = VALUES(kind), title = VALUES(title), ref_url = VALUES(ref_url), last_seen = GREATEST(last_seen, VALUES(last_seen))",
            [$f->clientId, $f->provider, mb_substr($f->externalId, 0, 190), $f->deviceId, $f->severity->value, mb_substr($f->kind, 0, 64), mb_substr($f->title, 0, 300), mb_substr($f->ref, 0, 500), $first, $last, $f->status->value]
        );

        return (int) $this->sql->val('SELECT id FROM security_finding WHERE client_id = ? AND provider = ? AND external_id = ?', [$f->clientId, $f->provider, mb_substr($f->externalId, 0, 190)]);
    }

    public function get(?int $actorUserId, int $clientId, int $id): ?SecurityFinding
    {
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $row = $this->sql->one('SELECT * FROM security_finding WHERE client_id = ? AND id = ? AND suspended_at IS NULL', [$clientId, $id]);

        return $row === null ? null : self::hydrate($row);
    }

    /** @return list<SecurityFinding> newest first */
    public function list(?int $actorUserId, int $clientId, ?FindingStatus $status = null, ?Severity $atLeast = null, ?int $deviceId = null, int $limit = 100): array
    {
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $sql = 'SELECT * FROM security_finding WHERE client_id = ? AND suspended_at IS NULL';
        $p = [$clientId];
        if ($status !== null) {
            $sql .= ' AND status = ?';
            $p[] = $status->value;
        }
        if ($deviceId !== null) {
            $sql .= ' AND device_id = ?';
            $p[] = $deviceId;
        }
        if ($atLeast !== null) {
            $names = array_map(static fn (Severity $s): string => $s->value, array_filter(Severity::cases(), static fn (Severity $s): bool => $s->rank() >= $atLeast->rank()));
            $sql .= ' AND severity IN (' . implode(',', array_fill(0, count($names), '?')) . ')';
            array_push($p, ...array_values($names));
        }
        $sql .= ' ORDER BY last_seen DESC, id DESC LIMIT ' . max(1, min(self::MAX_LIST, $limit));

        return array_map(self::hydrate(...), $this->sql->all($sql, $p));
    }

    /**
     * A filtered, paged list with the total, so every finding that matches can be reached (an edition lists all open detections with `$kinds` and `$statuses`;
     * {@see list()} returns only the newest `$limit`). Empty `$kinds` or `$statuses` mean "any". Newest first (`last_seen`, then id). Needs `security.view`.
     *
     * @param list<string> $kinds one or several finding kinds (`threat`, `vulnerability`, ...)
     * @param list<FindingStatus> $statuses one or several statuses
     * @return array{total:int,items:list<SecurityFinding>}
     */
    public function page(?int $actorUserId, int $clientId, array $kinds = [], array $statuses = [], ?Severity $atLeast = null, ?int $deviceId = null, ?string $provider = null, int $limit = 100, int $offset = 0): array
    {
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $where = ' FROM security_finding WHERE client_id = ? AND suspended_at IS NULL';
        $p = [$clientId];
        $kinds = array_values(array_unique(array_map(static fn (string $k): string => mb_substr($k, 0, 64), array_slice($kinds, 0, 50))));
        if ($kinds !== []) {
            $where .= ' AND kind IN (' . implode(',', array_fill(0, count($kinds), '?')) . ')';
            array_push($p, ...$kinds);
        }
        if ($statuses !== []) {
            $where .= ' AND status IN (' . implode(',', array_fill(0, count($statuses), '?')) . ')';
            array_push($p, ...array_map(static fn (FindingStatus $s): string => $s->value, $statuses));
        }
        if ($provider !== null && preg_match(ProviderRegistry::TOKEN_RE, $provider) === 1) {
            $where .= ' AND provider = ?';
            $p[] = $provider;
        }
        if ($deviceId !== null) {
            $where .= ' AND device_id = ?';
            $p[] = $deviceId;
        }
        if ($atLeast !== null) {
            $names = array_map(static fn (Severity $s): string => $s->value, array_filter(Severity::cases(), static fn (Severity $s): bool => $s->rank() >= $atLeast->rank()));
            $where .= ' AND severity IN (' . implode(',', array_fill(0, count($names), '?')) . ')';
            array_push($p, ...array_values($names));
        }
        $total = (int) $this->sql->val('SELECT COUNT(*)' . $where, $p);
        $rows = $this->sql->all('SELECT *' . $where . ' ORDER BY last_seen DESC, id DESC LIMIT ' . max(1, min(self::MAX_LIST, $limit)) . ' OFFSET ' . max(0, $offset), $p);

        return ['total' => $total, 'items' => array_map(self::hydrate(...), $rows)];
    }

    /**
     * Moves a finding to a status. False when the finding is not this client's or already has that status. Audited. The scheduler's housekeeping passes
     * {@see SecuritySystemActor::instance()}: the row then carries no user (`status_by` NULL) and the audit entry no actor.
     */
    public function setStatus(int|SecuritySystemActor|null $actor, int $clientId, int $id, FindingStatus $to): bool
    {
        $this->access->require($actor, SecurityAbility::MANAGE, $clientId);
        $actorUserId = is_int($actor) ? $actor : null;
        $row = $this->sql->one('SELECT status FROM security_finding WHERE client_id = ? AND id = ?', [$clientId, $id]);
        if ($row === null || $row['status'] === $to->value) {
            return false;
        }
        $this->sql->run('UPDATE security_finding SET status = ?, status_by = ?, status_at = ? WHERE client_id = ? AND id = ?', [$to->value, $actorUserId, $this->sql->utcNow(), $clientId, $id]);
        $this->audit->record(SecurityAudit::FINDING_STATUS_CHANGED, $actorUserId, 'security_finding', $id, "Security finding status changed to {$to->value}", ['client_id' => $clientId, 'from' => (string) $row['status'], 'to' => $to->value]);

        return true;
    }

    /** @param array<string,mixed> $r */
    private static function hydrate(array $r): SecurityFinding
    {
        $utc = new \DateTimeZone('UTC');

        return new SecurityFinding(
            (string) $r['provider'],
            (int) $r['client_id'],
            $r['device_id'] === null ? null : (int) $r['device_id'],
            Severity::tryFrom((string) $r['severity']) ?? Severity::Info,
            (string) $r['kind'],
            (string) $r['title'],
            (string) $r['ref_url'],
            new \DateTimeImmutable((string) $r['first_seen'], $utc),
            new \DateTimeImmutable((string) $r['last_seen'], $utc),
            (string) $r['external_id'],
            FindingStatus::tryFrom((string) $r['status']) ?? FindingStatus::Open,
            (int) $r['id'],
        );
    }
}
