<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

use RivetCore\Database\TransactionGuard;
use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityAudit;

/**
 * Drift: the agent reports the hash of the effective configuration it runs; when it differs from the revision last VERIFIED on that device, a drift record is
 * kept. Nothing here ever writes to a device or redeploys: correcting drift is a person's new deployment, accepting it or ignoring it is a person's decision
 * ({@see resolve()}). With no verified baseline (nothing was ever successfully deployed for the profile) there is nothing to drift from and nothing is recorded.
 *
 * @api
 */
final class ConfigDriftDetector
{
    public const OPEN = 'open';
    public const ACCEPTED = 'accepted';
    public const IGNORED = 'ignored';
    public const RESOLVED = 'resolved';

    private readonly ConfigAccess $access;
    private readonly ConfigGate $gate;

    public function __construct(
        private readonly Sql $sql,
        ?ConfigGate $gate = null,
        private readonly SecurityAudit $audit = new SecurityAudit(),
        ?AccessPolicyInterface $policy = null,
        ?ConfigCompanyScope $company = null,
    ) {
        $this->gate = $gate ?? ConfigGate::closed();
        $this->access = new ConfigAccess($policy, $company);
    }

    /**
     * The agent's report. Returns the open drift id, or null when the device matches (an earlier drift is then closed as `resolved`) or has no baseline.
     * A drift a person already accepted or ignored stays decided while the same hash is reported; a different hash opens it again.
     */
    public function report(int $clientId, int $deviceId, int $profileId, string $reportedHash): ?int
    {
        $this->gate->require();
        $reported = strtolower(trim($reportedHash));
        if ($clientId <= 0 || $deviceId <= 0 || $profileId <= 0 || preg_match('/^[0-9a-f]{64}$/D', $reported) !== 1) {
            throw new \InvalidArgumentException('A drift report needs a client, a device, a profile and a SHA-256 hash.');
        }

        return TransactionGuard::run($this->sql->database(), function () use ($clientId, $deviceId, $profileId, $reported): ?int {
            $base = $this->sql->one('SELECT revision_id, content_hash FROM security_config_applied WHERE client_id = ? AND device_id = ? AND profile_id = ?', [$clientId, $deviceId, $profileId]);
            if ($base === null) {
                return null;
            }
            $now = $this->sql->utcNow();
            $cur = $this->sql->one('SELECT id, status, reported_hash, expected_hash FROM security_config_drift WHERE client_id = ? AND device_id = ? AND profile_id = ?', [$clientId, $deviceId, $profileId]);
            if (hash_equals((string) $base['content_hash'], $reported)) {
                if ($cur !== null && in_array($cur['status'], [self::OPEN, self::ACCEPTED, self::IGNORED], true)) {
                    $this->sql->run("UPDATE security_config_drift SET status = 'resolved', resolved_at = ?, last_seen = ? WHERE client_id = ? AND id = ?", [$now, $now, $clientId, (int) $cur['id']]);
                    $this->audit->record(ConfigAudit::DRIFT_RESOLVED, null, 'security_config_drift', (int) $cur['id'], 'Drift ended: the device matches again.', ['client_id' => $clientId, 'device' => $deviceId, 'profile' => $profileId]);
                }

                return null;
            }
            if ($cur === null) {
                $id = $this->sql->insert(
                    "INSERT INTO security_config_drift (client_id, device_id, profile_id, revision_id, expected_hash, reported_hash, status, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?)",
                    [$clientId, $deviceId, $profileId, (int) $base['revision_id'], $base['content_hash'], $reported, $now, $now]
                );
                $this->audit->record(ConfigAudit::DRIFT_DETECTED, null, 'security_config_drift', $id, 'Configuration drift detected.', ['client_id' => $clientId, 'device' => $deviceId, 'profile' => $profileId, 'expected' => $base['content_hash'], 'reported' => $reported]);

                return $id;
            }
            $id = (int) $cur['id'];
            $same = hash_equals((string) $cur['reported_hash'], $reported) && hash_equals((string) $cur['expected_hash'], (string) $base['content_hash']);
            $decided = in_array($cur['status'], [self::ACCEPTED, self::IGNORED], true) && $same;
            $status = $decided ? (string) $cur['status'] : self::OPEN;
            if ($decided) {
                $this->sql->run('UPDATE security_config_drift SET last_seen = ? WHERE client_id = ? AND id = ?', [$now, $clientId, $id]);
            } else {
                $this->sql->run(
                    "UPDATE security_config_drift SET revision_id = ?, expected_hash = ?, reported_hash = ?, status = 'open', last_seen = ?, resolved_by = NULL, resolved_at = NULL WHERE client_id = ? AND id = ?",
                    [(int) $base['revision_id'], $base['content_hash'], $reported, $now, $clientId, $id]
                );
            }
            if ($status === self::OPEN && ($cur['status'] !== self::OPEN || !$same)) {
                $this->audit->record(ConfigAudit::DRIFT_DETECTED, null, 'security_config_drift', $id, 'Configuration drift detected.', ['client_id' => $clientId, 'device' => $deviceId, 'profile' => $profileId, 'expected' => $base['content_hash'], 'reported' => $reported]);
            }

            return $status === self::OPEN ? $id : null;
        }, $this->audit->service());
    }

    /**
     * The drift report from the outputs of a device's finished `sec_config_hash` jobs (one per managed file of the profile): the effective hash is the
     * last verified one when every file reports it, otherwise a hash no revision has ({@see ConfigAgentJobs::effectiveHash()}). Same result as {@see report()}.
     *
     * @param list<string> $outputs
     */
    public function reportAgentFiles(int $clientId, int $deviceId, int $profileId, array $outputs): ?int
    {
        $this->gate->require();
        if ($outputs === []) {
            throw new \InvalidArgumentException('A drift report needs at least one job output.');
        }
        $base = $this->sql->one('SELECT content_hash FROM security_config_applied WHERE client_id = ? AND device_id = ? AND profile_id = ?', [$clientId, $deviceId, $profileId]);
        if ($base === null) {
            return null;
        }

        return $this->report($clientId, $deviceId, $profileId, ConfigAgentJobs::effectiveHash(array_map(ConfigAgentJobs::parseReport(...), $outputs), (string) $base['content_hash']));
    }

    /** A person's decision about an open drift: `accepted` (the device's state is intended) or `ignored`. Needs `config.deploy`. */
    public function resolve(ConfigActor $actor, int $clientId, int $driftId, string $decision): void
    {
        $this->gate->require();
        $this->access->require($actor->userId, SecurityAbility::CONFIG_DEPLOY, $clientId);
        // a drift on a company-wide profile is the company's to decide: a department only sees it
        $owner = $this->sql->val('SELECT p.client_id FROM security_config_drift d JOIN security_config_profile p ON p.id = d.profile_id WHERE d.client_id = ? AND d.id = ?', [$clientId, $driftId]);
        if ($owner !== null && $owner !== false && (int) $owner === 0) {
            $this->access->requireCompany($actor->userId, SecurityAbility::CONFIG_DEPLOY);
        }
        if (!in_array($decision, [self::ACCEPTED, self::IGNORED], true)) {
            throw new \InvalidArgumentException('A decision is accepted or ignored.');
        }
        $n = $this->sql->run("UPDATE security_config_drift SET status = ?, resolved_by = ?, resolved_at = ? WHERE client_id = ? AND id = ? AND status = 'open'", [$decision, $actor->userId, $this->sql->utcNow(), $clientId, $driftId]);
        if ($n !== 1) {
            throw new \LogicException('No such open drift for this client.');
        }
        $this->audit->record(ConfigAudit::DRIFT_RESOLVED, $actor->userId, 'security_config_drift', $driftId, 'Drift ' . $decision . '.', ['client_id' => $clientId, 'decision' => $decision, 'role' => $actor->role]);
    }

    /** @return list<array<string,mixed>> */
    public function list(?int $actorUserId, int $clientId, ?string $status = self::OPEN, int $limit = 100): array
    {
        $this->gate->require();
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        // a department reads the profile, revision and expected hash only of a revision that is its own. The owner is decided by the revision the drift row names (a revision
        // stays when its profile is deleted, so a deleted company profile still counts as the company's); when the owner cannot be told (no such revision) nothing is shown.
        // `company` says that the baseline is a company-wide one.
        $own = 'r.client_id = d.client_id';
        $sql = 'SELECT d.id, d.device_id, CASE WHEN ' . $own . ' THEN d.profile_id ELSE NULL END AS profile_id, CASE WHEN ' . $own . ' THEN d.revision_id ELSE NULL END AS revision_id,
            CASE WHEN ' . $own . ' THEN d.expected_hash ELSE NULL END AS expected_hash, d.reported_hash, d.status, d.first_seen, d.last_seen, (r.client_id = 0) AS company
            FROM security_config_drift d LEFT JOIN security_config_revision r ON r.id = d.revision_id WHERE d.client_id = ?';
        $p = [$clientId];
        if ($status !== null) {
            $sql .= ' AND d.status = ?';
            $p[] = $status;
        }

        return array_map(static fn (array $r): array => ['company' => (int) $r['company'] === 1] + $r, $this->sql->all($sql . ' ORDER BY d.last_seen DESC, d.id DESC LIMIT ' . max(1, min(500, $limit)), $p));
    }
}
