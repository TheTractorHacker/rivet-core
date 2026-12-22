<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv;

use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityAccess;

/**
 * The details of ClamAV findings (table `clamav_finding_detail`, migration 0076), tenant-scoped through the finding: every statement joins `security_finding` on the client, so a row follows its finding when the device moves to another client and never answers for another client's finding. A row exists only when there is something to
 * keep (a hash, the mark "unverified", an outcome). {@see get()} needs `security.view`; the write methods are the sync of an agent report and ask for no ability,
 * like {@see QuarantineStore::record()}.
 *
 * @api
 */
final class FindingDetailStore
{
    private readonly SecurityAccess $access;

    public function __construct(private readonly Sql $sql, ?AccessPolicyInterface $policy = null)
    {
        $this->access = new SecurityAccess($policy);
    }

    public function get(?int $actorUserId, int $clientId, int $findingId): ?FindingDetail
    {
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);

        return $this->read($clientId, $findingId);
    }

    /** The detail without an ability check (for the provider's own use). */
    public function read(int $clientId, int $findingId): ?FindingDetail
    {
        $r = $this->sql->one('SELECT d.*, f.client_id FROM clamav_finding_detail d JOIN security_finding f ON f.id = d.finding_id WHERE f.client_id = ? AND d.finding_id = ?', [$clientId, $findingId]);
        if ($r === null) {
            return null;
        }

        return new FindingDetail(
            (int) $r['client_id'],
            (int) $r['finding_id'],
            (string) $r['sha256'],
            (int) $r['unverified'] === 1,
            (string) $r['outcome'],
            (string) $r['outcome_reason'],
            $r['links_remaining'] === null ? null : (int) $r['links_remaining'],
            $r['outcome_job_id'] === null ? null : (string) $r['outcome_job_id'],
            $r['outcome_at'] === null ? null : new \DateTimeImmutable((string) $r['outcome_at'], new \DateTimeZone('UTC')),
            (string) ($r['path'] ?? ''),
            (int) ($r['verified'] ?? 0) === 1,
        );
    }

    /** The hash recorded for a finding when a scan reported it, or null. */
    public function hashOf(int $clientId, int $findingId): ?string
    {
        $h = $this->sql->val('SELECT d.sha256 FROM clamav_finding_detail d JOIN security_finding f ON f.id = d.finding_id WHERE f.client_id = ? AND d.finding_id = ?', [$clientId, $findingId]);

        return is_string($h) && preg_match(ClamAvProtocol::SHA256_RE, $h) === 1 ? $h : null;
    }

    /**
     * What a scan report says about a finding it listed: its hash (a valid one, or '' for none) and whether it is unverified. A finding with neither gets no row; an
     * existing row has its hash and mark replaced by what the latest scan said (a scan without a hash clears the old one: the file may have changed).
     */
    public function noteScan(int $clientId, int $findingId, string $sha256, bool $unverified, bool $verified = false): void
    {
        $sha256 = preg_match(ClamAvProtocol::SHA256_RE, $sha256) === 1 ? $sha256 : '';
        $verified = $verified && !$unverified;
        if ($sha256 === '' && !$unverified && !$verified) {
            $this->sql->run('UPDATE clamav_finding_detail d JOIN security_finding f ON f.id = d.finding_id SET d.sha256 = ?, d.unverified = 0, d.verified = 0 WHERE f.client_id = ? AND d.finding_id = ?', ['', $clientId, $findingId]);

            return;
        }
        $this->sql->run('INSERT INTO clamav_finding_detail (finding_id, sha256, unverified, verified) SELECT id, ?, ?, ? FROM security_finding WHERE client_id = ? AND id = ? ON DUPLICATE KEY UPDATE sha256 = VALUES(sha256), unverified = VALUES(unverified), verified = VALUES(verified)',
            [$sha256, $unverified ? 1 : 0, $verified ? 1 : 0, $clientId, $findingId]);
    }

    /** The exact path of a finding whose title shows it redacted ('' when the title is exact). */
    public function exactPathOf(int $clientId, int $findingId): string
    {
        return (string) ($this->sql->val('SELECT d.path FROM clamav_finding_detail d JOIN security_finding f ON f.id = d.finding_id WHERE f.client_id = ? AND d.finding_id = ?', [$clientId, $findingId]) ?? '');
    }

    /** Keeps (or, with '', drops) the exact path of a finding whose title shows the path redacted. */
    public function notePath(int $clientId, int $findingId, string $path): void
    {
        if ($path === '') {
            $this->sql->run("UPDATE clamav_finding_detail d JOIN security_finding f ON f.id = d.finding_id SET d.path = NULL WHERE f.client_id = ? AND d.finding_id = ? AND d.path IS NOT NULL", [$clientId, $findingId]);

            return;
        }
        $this->sql->run('INSERT INTO clamav_finding_detail (finding_id, path) SELECT id, ? FROM security_finding WHERE client_id = ? AND id = ? ON DUPLICATE KEY UPDATE path = VALUES(path)', [$path, $clientId, $findingId]);
    }

    /**
     * A scan reported these findings without a hash: a hash an earlier scan recorded for them is dropped.
     *
     * @param list<int> $findingIds
     */
    public function clearHashes(int $clientId, array $findingIds): void
    {
        foreach (array_chunk($findingIds, 200) as $chunk) {
            $this->sql->run("UPDATE clamav_finding_detail d JOIN security_finding f ON f.id = d.finding_id SET d.sha256 = '', d.unverified = 0, d.verified = 0 WHERE f.client_id = ? AND (d.sha256 <> '' OR d.unverified = 1 OR d.verified = 1) AND d.finding_id IN (" . implode(',', array_fill(0, count($chunk), '?')) . ')', [$clientId, ...$chunk]);
        }
    }

    /** Records the outcome of a request that did not go through (or went through only in part). */
    public function recordOutcome(int $clientId, int $findingId, string $outcome, string $reason, ?int $linksRemaining, ?string $jobId): void
    {
        if (!in_array($outcome, FindingOutcome::ALL, true)) {
            throw new \InvalidArgumentException('Unknown outcome.');
        }
        $reason = preg_match('/^[a-z0-9_]{1,40}$/D', $reason) === 1 ? $reason : 'unrecognised';
        $this->sql->run('INSERT INTO clamav_finding_detail (finding_id, outcome, outcome_reason, links_remaining, outcome_job_id, outcome_at) SELECT id, ?, ?, ?, ?, ? FROM security_finding WHERE client_id = ? AND id = ? '
            . 'ON DUPLICATE KEY UPDATE outcome = VALUES(outcome), outcome_reason = VALUES(outcome_reason), links_remaining = VALUES(links_remaining), outcome_job_id = VALUES(outcome_job_id), outcome_at = VALUES(outcome_at)',
            [$outcome, $reason, $linksRemaining === null ? null : max(0, $linksRemaining), $jobId, $this->sql->utcNow(), $clientId, $findingId]);
    }

    /** The finding is handled: whatever outcome an earlier request left is cleared (a row that held only that is kept; it is small). */
    public function clearOutcome(int $clientId, int $findingId): void
    {
        $this->sql->run("UPDATE clamav_finding_detail d JOIN security_finding f ON f.id = d.finding_id SET d.outcome = '', d.outcome_reason = '', d.links_remaining = NULL, d.outcome_job_id = NULL, d.outcome_at = NULL WHERE f.client_id = ? AND d.finding_id = ?", [$clientId, $findingId]);
    }
}
