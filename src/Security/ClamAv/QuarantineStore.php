<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv;

use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityAccess;
use RivetCore\Security\SecurityAudit;

/**
 * Quarantine records (table `clamav_quarantine`), tenant-scoped on `client_id`. {@see record()} is the sync of an agent report (no ability check);
 * reads need `security.view` and {@see setStatus()} `security.manage` and is audited (`clamav.quarantine.<status>`).
 *
 * @api
 */
final class QuarantineStore
{
    public const MAX_LIST = 500;

    private readonly SecurityAccess $access;

    public function __construct(private readonly Sql $sql, private readonly SecurityAudit $audit = new SecurityAudit(), ?AccessPolicyInterface $policy = null)
    {
        $this->access = new SecurityAccess($policy);
    }

    /** Inserts the record, or returns the existing one of the same device and agent item (a report applied twice changes nothing). */
    public function record(int $clientId, int $deviceId, string $itemId, string $path, string $sha256, int $size, string $threat, ?int $findingId, ?int $by, ?\DateTimeImmutable $at = null): int
    {
        if ($clientId <= 0 || $deviceId <= 0 || preg_match(ClamAvProtocol::ITEM_ID_RE, $itemId) !== 1) {
            throw new \InvalidArgumentException('A quarantine record needs a client, a device and the agent item id.');
        }
        $when = ($at ?? new \DateTimeImmutable('@' . $this->sql->time()))->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s');
        $this->sql->run(
            'INSERT IGNORE INTO clamav_quarantine (client_id, device_id, item_id, original_path, sha256, size_bytes, threat, status, finding_id, quarantined_by, quarantined_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [$clientId, $deviceId, $itemId, mb_substr($path, 0, 1024), preg_match('/^[0-9a-f]{64}$/D', $sha256) === 1 ? $sha256 : '', max(0, $size), mb_substr($threat, 0, 120), QuarantineStatus::Quarantined->value, $findingId, $by, $when]
        );

        return (int) $this->sql->val('SELECT id FROM clamav_quarantine WHERE device_id = ? AND item_id = ? AND client_id = ?', [$deviceId, $itemId, $clientId]);
    }

    public function get(?int $actorUserId, int $clientId, int $id): ?QuarantineRecord
    {
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $row = $this->sql->one('SELECT * FROM clamav_quarantine WHERE client_id = ? AND id = ?', [$clientId, $id]);

        return $row === null ? null : self::hydrate($row);
    }

    /** @return list<QuarantineRecord> newest first */
    public function list(?int $actorUserId, int $clientId, ?QuarantineStatus $status = null, ?int $deviceId = null, int $limit = 100): array
    {
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $sql = 'SELECT * FROM clamav_quarantine WHERE client_id = ?';
        $p = [$clientId];
        if ($status !== null) {
            $sql .= ' AND status = ?';
            $p[] = $status->value;
        }
        if ($deviceId !== null) {
            $sql .= ' AND device_id = ?';
            $p[] = $deviceId;
        }
        $sql .= ' ORDER BY quarantined_at DESC, id DESC LIMIT ' . max(1, min(self::MAX_LIST, $limit));

        return array_map(self::hydrate(...), $this->sql->all($sql, $p));
    }

    /** Moves a record to a status (the agent did it, or a person records a decision). False when it is not this client's or already has the status. Audited. */
    public function setStatus(?int $actorUserId, int $clientId, int $id, QuarantineStatus $to, bool $checkAbility = true): bool
    {
        if ($checkAbility) {
            $this->access->require($actorUserId, SecurityAbility::MANAGE, $clientId);
        }
        $row = $this->sql->one('SELECT status, device_id FROM clamav_quarantine WHERE client_id = ? AND id = ?', [$clientId, $id]);
        if ($row === null || $row['status'] === $to->value) {
            return false;
        }
        $this->sql->run('UPDATE clamav_quarantine SET status = ?, status_by = ?, status_at = ? WHERE client_id = ? AND id = ?', [$to->value, $actorUserId, $this->sql->utcNow(), $clientId, $id]);
        $this->audit->record('clamav.quarantine.' . $to->value, $actorUserId, 'clamav_quarantine', $id, "ClamAV quarantine item marked {$to->value}", ['client_id' => $clientId, 'device_id' => (int) $row['device_id'], 'from' => (string) $row['status'], 'to' => $to->value]);

        return true;
    }

    /** @param array<string,mixed> $r */
    private static function hydrate(array $r): QuarantineRecord
    {
        return new QuarantineRecord(
            (int) $r['id'],
            (int) $r['client_id'],
            (int) $r['device_id'],
            (string) $r['item_id'],
            (string) $r['original_path'],
            (string) $r['sha256'],
            (int) $r['size_bytes'],
            (string) $r['threat'],
            QuarantineStatus::tryFrom((string) $r['status']) ?? QuarantineStatus::Quarantined,
            $r['finding_id'] === null ? null : (int) $r['finding_id'],
            new \DateTimeImmutable((string) $r['quarantined_at'], new \DateTimeZone('UTC')),
        );
    }
}
