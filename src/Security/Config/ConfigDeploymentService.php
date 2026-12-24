<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

use RivetCore\Database\TransactionGuard;
use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\DeployStep;
use RivetCore\Security\ProviderRegistry;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityAudit;

/**
 * Deployment of a published revision to devices: approval, schedule, staging (a test group first, then {@see promote()}), the agent-side progress, verification
 * and rollback. A deployment row carries only the states before dispatch (draft, awaiting approval, scheduled, queued, canceled); what is happening on the
 * devices is on the device rows and summarised by {@see status()}.
 *
 * HONESTY: a device reaches `successful` only through {@see recordVerification()}, which compares the hash the agent reports it is running with the revision's
 * hash and requires a healthy service. {@see advance()} refuses `successful`. A rollback is also only recorded when the agent reports it
 * ({@see recordRollback()}) or when a rollback deployment of the previous revision verifies ({@see requestRollback()}).
 *
 * Abilities: creating, starting, promoting, cancelling, retrying and rolling back need `config.deploy`; reading needs `security.view`; the agent-side calls
 * ({@see advance()}, {@see recordVerification()}, {@see recordRollback()}, {@see releaseDue()}) are system actions of the edition's agent endpoint and are audited without a user.
 * Every transition is audited; every statement filters on `client_id`.
 *
 * @api
 */
final class ConfigDeploymentService
{
    public const MAX_DEVICES = 1000;

    private readonly ConfigAccess $access;

    /** True while a company-wide rollout method (which has checked the company-wide right) drives the department deployments of the rollout. */
    private bool $viaRollout = false;
    private int $txDepth = 0;
    private readonly ConfigGate $gate;

    /**
     * @param \Closure(int,list<int>):list<int> $deviceScope given a client and device ids, returns those ids that belong to the client (Core has no device table)
     * @param (\Closure(int,list<int>):array<int,array{site_id?:int,group_ids?:list<int>,os?:string}>)|null $deviceContext given a client and device ids, returns per device id the
     *        facts a `site`, `group` or `os` layer is matched against ({@see ConfigInheritance::reaches()}). Without it a revision of those layers can not be deployed
     *        (Core can not tell which devices it reaches, so it refuses); `client` and `device` layers need none
     */
    public function __construct(
        private readonly Sql $sql,
        private readonly ConfigProfileStore $profiles,
        private readonly ConfigApprovalService $approvals,
        private readonly ProviderRegistry $providers,
        private readonly \Closure $deviceScope,
        ?ConfigGate $gate = null,
        private readonly SecurityAudit $audit = new SecurityAudit(),
        ?AccessPolicyInterface $policy = null,
        private readonly ?\Closure $deviceContext = null,
        private readonly ?ConfigCompanyScope $company = null,
    ) {
        $this->gate = $gate ?? ConfigGate::closed();
        $this->access = new ConfigAccess($policy, $company);
    }

    /**
     * Creates a draft deployment. `$testDeviceIds` (a subset of the devices) form the test wave that is deployed first; the others wait for {@see promote()}.
     *
     * @param list<int> $deviceIds
     * @param list<int> $testDeviceIds
     */
    public function create(ConfigActor $actor, int $clientId, int $revisionId, array $deviceIds, array $testDeviceIds = [], ?\DateTimeImmutable $scheduledAt = null): int
    {
        $this->gate->require();
        if ($clientId <= 0) {
            throw new \InvalidArgumentException('A deployment belongs to a department; a company-wide revision is deployed with createRollout().');
        }
        if (!$this->viaRollout) {
            $this->access->require($actor->userId, SecurityAbility::CONFIG_DEPLOY, $clientId);
        }
        // a person's own call finds only the department's own revisions (a company revision id answers exactly like an id that does not exist); the rollout's rollbacks look further
        $rev = $this->profiles->revision($clientId, $revisionId, $this->viaRollout) ?? throw new \InvalidArgumentException('No such revision for this client.');
        if (!$rev->intact()) {
            throw new \LogicException('The revision does not match its hash; it will not be deployed.');
        }
        if (!$this->approvals->profileExists($clientId, $revisionId)) {
            throw new \LogicException('The profile of this revision was deleted; the revision will not be deployed.');
        }
        $devices = self::ids($deviceIds);
        $tests = self::ids($testDeviceIds);
        if ($devices === [] || count($devices) > self::MAX_DEVICES) {
            throw new \InvalidArgumentException('A deployment targets 1 to ' . self::MAX_DEVICES . ' devices.');
        }
        if (array_diff($tests, $devices) !== []) {
            throw new \InvalidArgumentException('The test devices must be among the devices.');
        }
        $owned = array_map('intval', ($this->deviceScope)($clientId, $devices));
        if (array_diff($devices, $owned) !== []) {
            throw new \InvalidArgumentException('A device does not belong to this client.');
        }
        $this->requireReached($rev, $clientId, $devices);
        $at = null;
        if ($scheduledAt !== null) {
            if ($scheduledAt->getTimestamp() <= $this->sql->time()) {
                throw new \InvalidArgumentException('The schedule must be in the future.');
            }
            $at = gmdate('Y-m-d H:i:s', $scheduledAt->getTimestamp());
        }

        return $this->atomically(fn (): int => $this->insertDeployment($actor, $clientId, $rev, $devices, $tests, $at, null));
    }

    /**
     * Writes one department deployment with its device rows (every row carries the device's own department as `client_id`).
     *
     * @param list<int> $devices
     * @param list<int> $tests
     */
    private function insertDeployment(ConfigActor $actor, int $clientId, ConfigRevision $rev, array $devices, array $tests, ?string $at, ?int $rolloutId): int
    {
        $now = $this->sql->utcNow();
        $id = $this->sql->insert(
            "INSERT INTO security_config_deployment (client_id, revision_id, state, scheduled_at, rollout_id, created_by, created_at, updated_at) VALUES (?, ?, 'draft', ?, ?, ?, ?, ?)",
            [$clientId, $rev->id, $at, $rolloutId, $actor->userId, $now, $now]
        );
        foreach ($devices as $d) {
            $prev = $this->sql->val('SELECT revision_id FROM security_config_applied WHERE client_id = ? AND device_id = ? AND profile_id = ?', [$clientId, $d, $rev->profileId]);
            $this->sql->run(
                "INSERT INTO security_config_deployment_device (client_id, deployment_id, device_id, wave, state, previous_revision_id, updated_at) VALUES (?, ?, ?, ?, 'draft', ?, ?)",
                [$clientId, $id, $d, in_array($d, $tests, true) ? 'test' : 'main', $prev === null || $prev === false ? null : (int) $prev, $now]
            );
        }
        $this->audit->record(ConfigAudit::DEPLOYMENT_CREATED, $actor->userId, 'security_config_deployment', $id, 'Deployment created.', ['client_id' => $clientId, 'revision' => $rev->id, 'devices' => count($devices), 'test_devices' => count($tests), 'scheduled' => $at, 'role' => $actor->role, 'rollout' => $rolloutId]);

        return $id;
    }

    /**
     * A revision is deployed only to devices its layer reaches: a `device` revision to that device, a `site`, `group` or `os` revision to the devices of that
     * site, group or operating system, a `client` revision to any device of the client. Otherwise a revision approved for one narrow layer (where a policy may
     * be looser than for the whole client) would be sent to every device. Checked when a deployment is created and again by the dispatcher right before a
     * device is sent anything (a device may have moved since).
     *
     * @param list<int> $devices
     * @return list<int> the devices the layer does not reach (empty: all are reached)
     * @throws \LogicException when the layer needs facts about the devices and no device context is wired
     */
    public function unreachedDevices(ConfigRevision $rev, int $clientId, array $devices): array
    {
        if ($rev->layer === ConfigLayer::CLIENT || $rev->layer === ConfigLayer::COMPANY) {
            return [];
        }
        $facts = [];
        if ($rev->layer !== ConfigLayer::DEVICE) {
            if ($this->deviceContext === null) {
                throw new \LogicException('This revision is for the ' . $rev->layer . ' layer and no device context is wired to tell which devices it reaches; it will not be deployed.');
            }
            $facts = ($this->deviceContext)($clientId, $devices);
        }

        return array_values(array_filter($devices, static fn (int $d): bool => !ConfigInheritance::reaches($rev, ['device_id' => $d] + (array) ($facts[$d] ?? []))));
    }

    /** @param list<int> $devices */
    private function requireReached(ConfigRevision $rev, int $clientId, array $devices): void
    {
        $missed = $this->unreachedDevices($rev, $clientId, $devices);
        if ($missed !== []) {
            throw new \InvalidArgumentException('The ' . $rev->layer . ' layer of this revision does not reach device ' . implode(', ', array_slice($missed, 0, 10)) . (count($missed) > 10 ? ' and ' . (count($missed) - 10) . ' more' : '') . '.');
        }
    }

    /**
     * Sends a draft deployment on its way: to `awaiting_approval` while the revision is not approved, otherwise to `scheduled` (a future time) or `queued`.
     * Call it again after the approval is decided. With a test wave only the test devices move; the rest wait for {@see promote()}.
     */
    public function start(ConfigActor $actor, int $clientId, int $deploymentId): DeploymentState
    {
        $this->gate->require();
        $this->requireDeploy($actor, $clientId, $deploymentId);

        return $this->startOne($actor, $clientId, $deploymentId, null);
    }

    /** @param bool|null $companyHasTest whether the rollout this deployment belongs to has a test wave anywhere (null: look at this deployment only) */
    private function startOne(ConfigActor $actor, int $clientId, int $deploymentId, ?bool $companyHasTest): DeploymentState
    {
        return $this->atomically(function () use ($actor, $clientId, $deploymentId, $companyHasTest): DeploymentState {
            $dep = $this->deployment($clientId, $deploymentId);
            $from = DeploymentState::from((string) $dep['state']);
            if (!in_array($from, [DeploymentState::Draft, DeploymentState::AwaitingApproval], true)) {
                throw new \LogicException('Only a draft or a deployment awaiting approval can be started (it is ' . $from->value . ').');
            }
            $revisionId = (int) $dep['revision_id'];
            if (!$this->approvals->profileExists($clientId, $revisionId)) {
                throw new \LogicException('The profile of this revision was deleted; the deployment cannot be started.');
            }
            $rec = $this->approvals->record($clientId, $revisionId);
            if ($rec !== null && $rec['status'] === ConfigApprovalService::REJECTED) {
                throw new \LogicException('The revision was rejected; it cannot be deployed.');
            }
            if (!$this->approvals->isDeployable($clientId, $revisionId)) {
                $to = DeploymentState::AwaitingApproval;
            } else {
                $to = $dep['scheduled_at'] !== null && strtotime((string) $dep['scheduled_at'] . ' UTC') > $this->sql->time() ? DeploymentState::Scheduled : DeploymentState::Queued;
            }
            if ($to === $from) {
                return $to;
            }
            $this->moveDeployment($clientId, $deploymentId, $from, $to, $actor->userId, $actor->role);
            $hasTest = $companyHasTest ?? (int) $this->sql->val("SELECT COUNT(*) FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? AND wave = 'test'", [$clientId, $deploymentId]) > 0;
            $this->moveDevices($clientId, $deploymentId, $hasTest ? 'test' : null, $to, $actor->userId);

            return $to;
        });
    }

    /** Moves scheduled deployments whose time has come to queued. A system call (cron). Returns how many. */
    public function releaseDue(int $clientId): int
    {
        $this->gate->require();
        $n = 0;
        $rows = $this->sql->all("SELECT id, rollout_id FROM security_config_deployment WHERE client_id = ? AND state = 'scheduled' AND scheduled_at <= ? ORDER BY id LIMIT 200", [$clientId, $this->sql->utcNow()]);
        foreach ($rows as $r) {
            $id = (int) $r['id'];
            try {
                $this->atomically(function () use ($clientId, $id, $r): void {
                    $this->moveDeployment($clientId, $id, DeploymentState::Scheduled, DeploymentState::Queued, null, 'system');
                    // a department deployment of a rollout waits for the test wave of the whole company, not only of its own devices
                    $hasTest = $r['rollout_id'] !== null
                        ? $this->canary((int) $r['rollout_id'])
                        : (int) $this->sql->val("SELECT COUNT(*) FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? AND wave = 'test'", [$clientId, $id]) > 0;
                    $this->moveDevices($clientId, $id, $hasTest ? 'test' : null, DeploymentState::Queued, null);
                });
                $n++;
            } catch (ConfigConflict $e) {
                error_log('security config release: deployment ' . $id . ': ' . $e->getMessage());   // it stays scheduled; the others go on
            }
        }

        return $n;
    }

    /** Releases the main wave after every test device is successful. */
    public function promote(ConfigActor $actor, int $clientId, int $deploymentId): void
    {
        $this->gate->require();
        $this->requireDeploy($actor, $clientId, $deploymentId);
        $this->atomically(function () use ($actor, $clientId, $deploymentId): void {
            $dep = $this->deployment($clientId, $deploymentId);
            if ($dep['state'] !== DeploymentState::Queued->value || $dep['promoted_at'] !== null) {
                throw new \LogicException('Only a started deployment that is not promoted yet can be promoted.');
            }
            $tests = $this->sql->all("SELECT state FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? AND wave = 'test'", [$clientId, $deploymentId]);
            if ($tests === []) {
                throw new \LogicException('This deployment has no test wave.');
            }
            foreach ($tests as $t) {
                if ($t['state'] !== DeploymentState::Successful->value) {
                    throw new \LogicException('Every test device must be successful before the rest is released.');
                }
            }
            $this->sql->run('UPDATE security_config_deployment SET promoted_at = ?, updated_at = ? WHERE client_id = ? AND id = ?', [$this->sql->utcNow(), $this->sql->utcNow(), $clientId, $deploymentId]);
            $this->moveDevices($clientId, $deploymentId, 'main', DeploymentState::Queued, $actor->userId);
        });
    }

    /**
     * Cancels what has not reached a device yet; a device that is already working finishes and reports. The rollback of a company-wide rollout's device is cancelled here too,
     * by a person with the company-wide right (it is a deployment of its own, which {@see cancelRollout()} leaves alone).
     * A deadlock (or error 1020) is repeated up to four times when this call opens the transaction; inside a transaction the caller already opened it is NOT repeated and the exception goes up (see {@see atomically()}, which also says what an audit event's fan-out does on a repeated attempt).
     */
    public function cancel(ConfigActor $actor, int $clientId, int $deploymentId): void
    {
        $this->gate->require();
        $this->requireDeploy($actor, $clientId, $deploymentId, true);
        $this->atomically(function () use ($actor, $clientId, $deploymentId): void {
            // the device rows first, in the order of their key (the dispatcher takes the device row before it writes anything that points at the deployment), then the deployment
            $this->sql->all('SELECT device_id FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? ORDER BY device_id FOR UPDATE', [$clientId, $deploymentId]);
            $dep = $this->deployment($clientId, $deploymentId);
            $this->moveDeployment($clientId, $deploymentId, DeploymentState::from((string) $dep['state']), DeploymentState::Canceled, $actor->userId, $actor->role);
            $this->moveDevices($clientId, $deploymentId, null, DeploymentState::Canceled, $actor->userId, true);
        });
    }

    /** Puts a failed device back in the queue (a person's decision). */
    public function retry(ConfigActor $actor, int $clientId, int $deploymentId, int $deviceId): void
    {
        $this->gate->require();
        $this->requireDeploy($actor, $clientId, $deploymentId);
        $this->atomically(function () use ($actor, $clientId, $deploymentId, $deviceId): void {
            $dep = $this->deployment($clientId, $deploymentId);
            if ($dep['state'] !== DeploymentState::Queued->value) {
                throw new \LogicException('Only a started deployment can retry a device.');
            }
            $row = $this->deviceRow($clientId, $deploymentId, $deviceId);
            if (!in_array($row['state'], [DeploymentState::Failed->value, DeploymentState::Offline->value], true)) {
                throw new \LogicException('Only a failed or offline device can be retried (it is ' . $row['state'] . ').');
            }
            if ($this->waitsForRelease($dep, $row)) {
                throw new ConfigConflict('This device waits for the test wave: it is retried after the rest of the rollout is released.');
            }
            $this->requireNotBusy($clientId, (int) $dep['revision_id'], $deviceId, $deploymentId);   // the device's own unfinished row (offline) is this deployment, not another one
            $this->setDevice($clientId, $deploymentId, $deviceId, DeploymentState::Queued, '', $actor->userId);
        });
    }

    /**
     * Rolls a device back to the revision it ran before, by deploying that revision again as a new deployment (returned id, in `queued`). The original row becomes
     * `rolled_back` only when the new deployment verifies on the device. With no previous revision there is nothing to deploy: restore the agent's backup.
     */
    public function requestRollback(ConfigActor $actor, int $clientId, int $deploymentId, int $deviceId): int
    {
        $this->gate->require();
        $this->requireDeploy($actor, $clientId, $deploymentId);

        return $this->atomically(function () use ($actor, $clientId, $deploymentId, $deviceId): int {
            $row = $this->deviceRow($clientId, $deploymentId, $deviceId);
            $state = DeploymentState::from((string) $row['state']);
            if (!in_array($state, [DeploymentState::Successful, DeploymentState::Failed], true)) {
                throw new \LogicException('Only a successful or failed device can be rolled back (it is ' . $state->value . ').');
            }
            if ($row['previous_revision_id'] === null) {
                throw new \LogicException('This device ran no earlier revision; restore the agent backup instead.');
            }
            $prev = (int) $row['previous_revision_id'];
            if (!$this->approvals->isDeployable($clientId, $prev)) {
                throw new \LogicException('The earlier revision is no longer deployable.');
            }
            $this->requireNotBusy($clientId, $prev, $deviceId);
            $id = $this->create($actor, $clientId, $prev, [$deviceId]);
            $this->sql->run('UPDATE security_config_deployment SET rollback_of = ? WHERE client_id = ? AND id = ?', [$deploymentId, $clientId, $id]);
            $this->start($actor, $clientId, $id);

            return $id;
        });
    }

    /**
     * The agent moves a device along: queued, downloading, validating, applying, verifying, offline, failed. Never `successful` (that needs the verification record)
     * and never a person's states. `$error` is required for `failed`.
     *
     * A deadlock (or error 1020) is repeated up to four times when this call opens the transaction; inside a transaction the caller already opened it is NOT repeated and the exception goes up (see {@see atomically()}, which also says what an audit event's fan-out does on a repeated attempt).
     */
    public function advance(int $clientId, int $deploymentId, int $deviceId, DeploymentState $to, string $error = ''): void
    {
        $this->gate->require();
        if (in_array($to, [DeploymentState::Successful, DeploymentState::Canceled, DeploymentState::Draft, DeploymentState::AwaitingApproval, DeploymentState::Scheduled, DeploymentState::RolledBack], true)) {
            throw new \LogicException('The agent cannot report ' . $to->value . ' this way.');
        }
        if ($to === DeploymentState::Failed && trim($error) === '') {
            throw new \InvalidArgumentException('A failure needs a reason.');
        }
        $this->atomically(function () use ($clientId, $deploymentId, $deviceId, $to, $error): void {
            $this->sql->one('SELECT state FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? AND device_id = ? FOR UPDATE', [$clientId, $deploymentId, $deviceId]);   // the same key and order as the dispatcher
            $dep = $this->deployment($clientId, $deploymentId);
            $running = $dep['state'] === DeploymentState::Queued->value;
            // a canceled deployment lets a device that was already working finish and report, but starts nothing new
            if (!$running && !($dep['state'] === DeploymentState::Canceled->value && $to !== DeploymentState::Queued)) {
                throw new \LogicException('The deployment is not running (it is ' . $dep['state'] . ').');
            }
            $row = $this->deviceRow($clientId, $deploymentId, $deviceId);
            // the agent only brings an offline device back; releasing a draft (unpromoted) device or re-queuing a failed one is a person's decision
            if ($to === DeploymentState::Queued && $row['state'] !== DeploymentState::Offline->value) {
                throw new \LogicException('The agent can only re-queue an offline device (it is ' . $row['state'] . ').');
            }
            // a row that was never sent anything waits for the release; a row whose job WAS sent is always recorded (a test device taken out of the group while its job
            // was on its way still reports, and that result counts)
            if (!$this->wasSent($clientId, $deploymentId, $deviceId) && $this->waitsForRelease($dep, $row)) {
                throw new \LogicException('The main wave is not released yet.');
            }
            $this->setDevice($clientId, $deploymentId, $deviceId, $to, $error, null);
        });
    }

    /**
     * The agent's verification report for a device in `verifying`: the hash of the effective configuration it runs and whether the service is healthy.
     * Only a healthy service running exactly the revision's hash makes the device `successful`; anything else makes it `failed`.
     */
    public function recordVerification(int $clientId, int $deploymentId, int $deviceId, string $reportedHash, bool $healthy, string $detail = ''): DeploymentState
    {
        $this->gate->require();

        return $this->atomically(function () use ($clientId, $deploymentId, $deviceId, $reportedHash, $healthy, $detail): DeploymentState {
            $dep = $this->deployment($clientId, $deploymentId);
            $rev = $this->profiles->revision($clientId, (int) $dep['revision_id'], true) ?? throw new \LogicException('The deployment\'s revision is missing.');
            $row = $this->deviceRow($clientId, $deploymentId, $deviceId);
            if ($row['state'] !== DeploymentState::Verifying->value) {
                throw new \LogicException('A device is verified only while it is verifying (it is ' . $row['state'] . ').');
            }
            $reported = strtolower(trim($reportedHash));
            $matches = preg_match('/^[0-9a-f]{64}$/D', $reported) === 1 && hash_equals($rev->contentHash, $reported);
            if (!($healthy && $matches)) {
                $why = !$matches ? 'The device reports a different effective configuration than the revision.' : 'The service is not healthy after applying the configuration.';
                $this->setDevice($clientId, $deploymentId, $deviceId, DeploymentState::Failed, mb_substr(trim($why . ' ' . $detail), 0, 300), null);

                return DeploymentState::Failed;
            }
            $this->setDevice($clientId, $deploymentId, $deviceId, DeploymentState::Successful, '', null, $reported);
            $now = $this->sql->utcNow();
            $this->sql->run(
                'INSERT INTO security_config_applied (client_id, device_id, profile_id, revision_id, content_hash, verified_at) VALUES (?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE revision_id = VALUES(revision_id), content_hash = VALUES(content_hash), verified_at = VALUES(verified_at)',
                [$clientId, $deviceId, $rev->profileId, $rev->id, $rev->contentHash, $now]
            );
            $this->sql->run("UPDATE security_config_drift SET status = 'resolved', resolved_at = ?, last_seen = ? WHERE client_id = ? AND device_id = ? AND profile_id = ? AND status = 'open'", [$now, $now, $clientId, $deviceId, $rev->profileId]);
            if ($dep['rollback_of'] !== null) {
                $orig = $this->sql->one('SELECT state FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? AND device_id = ?', [$clientId, (int) $dep['rollback_of'], $deviceId]);
                if ($orig !== null && in_array($orig['state'], [DeploymentState::Successful->value, DeploymentState::Failed->value], true)) {
                    $this->setDevice($clientId, (int) $dep['rollback_of'], $deviceId, DeploymentState::RolledBack, '', null);
                }
            }

            return DeploymentState::Successful;
        });
    }

    /**
     * The agent reports it restored the backup after a failure and what it now runs. `rolled_back` is recorded; when the hash is not the previous revision's, the
     * note says so (and drift will show it) instead of pretending the device is back to a known state.
     */
    public function recordRollback(int $clientId, int $deploymentId, int $deviceId, string $reportedHash): void
    {
        $this->gate->require();
        $this->atomically(function () use ($clientId, $deploymentId, $deviceId, $reportedHash): void {
            $row = $this->deviceRow($clientId, $deploymentId, $deviceId);
            if ($row['state'] !== DeploymentState::Failed->value) {
                throw new \LogicException('Only a failed device records a rollback (it is ' . $row['state'] . ').');
            }
            $note = '';
            $reported = strtolower(trim($reportedHash));
            if ($row['previous_revision_id'] !== null) {
                $prev = $this->profiles->revision($clientId, (int) $row['previous_revision_id'], true);
                if ($prev === null || preg_match('/^[0-9a-f]{64}$/D', $reported) !== 1 || !hash_equals($prev->contentHash, $reported)) {
                    $note = 'The restored configuration does not match the previous revision.';
                }
            } else {
                $note = 'No previous revision to compare the restored configuration with.';
            }
            $this->setDevice($clientId, $deploymentId, $deviceId, DeploymentState::RolledBack, $note, null);
        });
    }

    /**
     * Applies what the agent reported for ONE device: the outputs of its finished `sec_config_apply` jobs (one per managed file, see {@see ConfigAgentJobs}).
     * The host calls it once every file job of the device has finished. States are walked in order (downloading, validating, applying, verifying) through
     * {@see advance()}; a failure becomes `failed` with the agent's reason and, when every failed file was restored from its backup, `rolled_back` through
     * {@see recordRollback()}; success goes through {@see recordVerification()} with the one effective hash of the revision's files, so a device is
     * `successful` only when EVERY file reports exactly the revision's hash and a healthy service. Idempotent for states already passed.
     * A file that succeeded before another one failed stays as written on the device: the device is then failed or rolled_back for the failed file and the
     * person is expected to redeploy or roll back (the report says which file).
     *
     * @param list<string> $outputs the job outputs, at least one
     */
    public function recordAgentReports(int $clientId, int $deploymentId, int $deviceId, array $outputs): DeploymentState
    {
        $this->gate->require();
        if ($outputs === []) {
            throw new \InvalidArgumentException('An agent report needs at least one job output.');
        }
        $reports = array_map(ConfigAgentJobs::parseReport(...), $outputs);
        $dep = $this->deployment($clientId, $deploymentId);
        $rev = $this->profiles->revision($clientId, (int) $dep['revision_id'], true) ?? throw new \LogicException('The deployment\'s revision is missing.');
        $current = fn (): DeploymentState => DeploymentState::from((string) $this->deviceRow($clientId, $deploymentId, $deviceId)['state']);
        $walk = [DeploymentState::Downloading, DeploymentState::Validating, DeploymentState::Applying, DeploymentState::Verifying];
        $failed = array_values(array_filter($reports, static fn (array $r): bool => !$r['ok'] || in_array('failed', $r['states'], true)));
        $reached = [];
        foreach ($reports as $r) {
            foreach ($r['states'] as $s) {
                $reached[$s] = true;
            }
        }
        foreach ($walk as $i => $s) {
            $now = $current();
            $at = array_search($now, $walk, true);
            if (isset($reached[$s->value]) && ($now === DeploymentState::Queued || $now === DeploymentState::Offline || ($at !== false && $at < $i))) {
                if ($now === DeploymentState::Offline) {
                    $this->advance($clientId, $deploymentId, $deviceId, DeploymentState::Queued);
                }
                $this->advance($clientId, $deploymentId, $deviceId, $s);
            }
        }
        if ($failed !== []) {
            if ($current() === DeploymentState::Queued) {
                $this->advance($clientId, $deploymentId, $deviceId, DeploymentState::Downloading);
            }
            $why = trim(($failed[0]['file'] !== '' ? $failed[0]['file'] . ': ' : '') . ($failed[0]['detail'] !== '' ? $failed[0]['detail'] : 'The agent reported a failure.'));
            if ($current()->inFlight()) {
                $this->advance($clientId, $deploymentId, $deviceId, DeploymentState::Failed, $why);
            }
            $restored = array_filter($failed, static fn (array $r): bool => $r['rolled_back'] && in_array('rolled_back', $r['states'], true));
            if (count($restored) === count($failed) && $current() === DeploymentState::Failed) {
                $this->recordRollback($clientId, $deploymentId, $deviceId, $failed[0]['restored_hash'] !== '' ? $failed[0]['restored_hash'] : ConfigAgentJobs::ABSENT_HASH);

                return DeploymentState::RolledBack;
            }

            return $current();
        }
        foreach ($reports as $r) {
            if (!in_array('successful', $r['states'], true)) {
                if ($current()->inFlight()) {
                    $this->advance($clientId, $deploymentId, $deviceId, DeploymentState::Failed, 'The agent report is incomplete.');
                }

                return $current();
            }
        }
        $healthy = !in_array(false, array_column($reports, 'healthy'), true);

        return $this->recordVerification($clientId, $deploymentId, $deviceId, ConfigAgentJobs::effectiveHash($reports, $rev->contentHash), $healthy, 'agent report');
    }

    /**
     * The steps the agent runs for one device, from the provider's plan for the revision.
     *
     * @return list<DeployStep>
     */
    public function plan(int $clientId, int $deploymentId, int $deviceId, ?int $actorUserId = null): array
    {
        $this->gate->require();
        $dep = $this->deployment($clientId, $deploymentId);
        $this->deviceRow($clientId, $deploymentId, $deviceId);
        $rev = $this->profiles->revision($clientId, (int) $dep['revision_id'], true) ?? throw new \LogicException('The deployment\'s revision is missing.');
        if ($rev->clientId === 0) {
            $this->access->requireCompany($actorUserId, SecurityAbility::VIEW);   // the body of a company-wide revision is the company's: a department, or no person at all, is refused
        }
        if (!$rev->intact() || !$this->approvals->isDeployable($clientId, $rev->id)) {
            throw new \LogicException('The revision is not deployable.');
        }
        $provider = $this->providers->get($rev->provider) ?? throw new \LogicException('The provider is not registered.');
        $config = ['format' => $rev->format->value, 'body' => $rev->body];
        if ($rev->format === ConfigFormat::Json) {
            $d = json_decode($rev->body, true);
            $config = is_array($d) ? $d : $config;
        }

        return $provider->deployPlan($rev->contentHash, $config, $deviceId);
    }

    /**
     * The deployment's overall state, derived from its devices once it is dispatched.
     *
     * @return array{state:DeploymentState,counts:array<string,int>}
     */
    public function status(?int $actorUserId, int $clientId, int $deploymentId): array
    {
        $this->gate->require();
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $dep = $this->deployment($clientId, $deploymentId);
        $rows = $this->sql->all('SELECT state FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ?', [$clientId, $deploymentId]);
        $counts = [];
        foreach ($rows as $r) {
            $counts[(string) $r['state']] = ($counts[(string) $r['state']] ?? 0) + 1;
        }

        return ['state' => self::aggregate(DeploymentState::from((string) $dep['state']), $counts), 'counts' => $counts];
    }

    /**
     * @param array<string,int> $counts device states and how many
     */
    public static function aggregate(DeploymentState $stored, array $counts): DeploymentState
    {
        if ($stored !== DeploymentState::Queued) {
            return $stored;
        }
        $has = static fn (DeploymentState ...$s): bool => array_sum(array_map(static fn (DeploymentState $x): int => $counts[$x->value] ?? 0, $s)) > 0;
        if ($has(DeploymentState::Downloading, DeploymentState::Validating, DeploymentState::Applying, DeploymentState::Verifying)) {
            return DeploymentState::Applying;
        }
        if ($has(DeploymentState::Draft, DeploymentState::Queued)) {
            return DeploymentState::Queued;
        }
        if ($has(DeploymentState::Offline)) {
            return DeploymentState::Offline;
        }
        if ($has(DeploymentState::Failed)) {
            return DeploymentState::Failed;
        }
        if ($has(DeploymentState::RolledBack)) {
            return DeploymentState::RolledBack;
        }
        if ($has(DeploymentState::Successful)) {
            return DeploymentState::Successful;
        }

        return DeploymentState::Canceled;
    }

    /**
     * A page of the client's deployments, newest first, with the revision's hash and per-state device counts. `$state` filters on the state {@see status()} reports
     * (the derived one), not only the stored one. `started_at` is when the first device left draft, `finished_at` when the last device settled (null while one
     * is not settled); the tables hold no separate columns for them.
     *
     * @return array{total:int,rows:list<array<string,mixed>>}
     */
    public function page(?int $actorUserId, int $clientId, ?DeploymentState $state, int $limit, int $offset): array
    {
        $this->gate->require();
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $limit = max(1, min(200, $limit));
        $offset = max(0, $offset);
        $join = 'FROM security_config_deployment d LEFT JOIN security_config_revision r ON r.id = d.revision_id AND r.client_id IN (d.client_id, 0) WHERE d.client_id = ?';
        // a department never reads the profile id or the hash of a company-wide revision through its own list; `company` says that one applies
        $cols = 'd.id, d.revision_id, CASE WHEN r.client_id = 0 THEN NULL ELSE r.profile_id END AS profile_id, CASE WHEN r.client_id = 0 THEN NULL ELSE r.content_hash END AS content_hash, (r.client_id = 0) AS company, d.state, d.rollback_of, d.scheduled_at, d.promoted_at, d.created_by, d.created_at, d.updated_at';
        if ($state === null) {
            $total = (int) $this->sql->val('SELECT COUNT(*) ' . $join, [$clientId]);
            $rows = $this->sql->all("SELECT $cols $join ORDER BY d.created_at DESC, d.id DESC LIMIT $limit OFFSET $offset", [$clientId]);
            $counts = $this->deviceCounts($clientId, array_map(static fn (array $r): int => (int) $r['id'], $rows));
        } else {
            // the derived state depends on the devices: take the candidates (stored equal, or queued which derives), derive, then page
            $cand = $this->sql->all("SELECT $cols $join AND d.state IN (?, 'queued') ORDER BY d.created_at DESC, d.id DESC", [$clientId, $state->value]);
            $counts = $this->deviceCounts($clientId, array_map(static fn (array $r): int => (int) $r['id'], $cand));
            $cand = array_values(array_filter($cand, static fn (array $r): bool => self::aggregate(DeploymentState::from((string) $r['state']), $counts[(int) $r['id']] ?? []) === $state));
            $total = count($cand);
            $rows = array_slice($cand, $offset, $limit);
        }
        $times = $this->deviceTimes($clientId, array_map(static fn (array $r): int => (int) $r['id'], $rows));
        $out = [];
        foreach ($rows as $r) {
            $id = (int) $r['id'];
            $c = $counts[$id] ?? [];
            $t = $times[$id] ?? ['started' => null, 'finished' => null];
            $out[] = $r + ['effective_state' => self::aggregate(DeploymentState::from((string) $r['state']), $c)->value, 'counts' => $c, 'started_at' => $t['started'], 'finished_at' => $t['finished']];
        }

        return ['total' => $total, 'rows' => $out];
    }

    /**
     * @param list<int> $ids
     * @return array<int,array<string,int>> deployment id => device state => count
     */
    private function deviceCounts(int $clientId, array $ids): array
    {
        $out = [];
        foreach (array_chunk($ids, 500) as $chunk) {
            $in = implode(',', array_fill(0, count($chunk), '?'));
            foreach ($this->sql->all("SELECT deployment_id, state, COUNT(*) AS n FROM security_config_deployment_device WHERE client_id = ? AND deployment_id IN ($in) GROUP BY deployment_id, state", [$clientId, ...$chunk]) as $r) {
                $out[(int) $r['deployment_id']][(string) $r['state']] = (int) $r['n'];
            }
        }

        return $out;
    }

    /**
     * @param list<int> $ids
     * @return array<int,array{started:?string,finished:?string}>
     */
    private function deviceTimes(int $clientId, array $ids): array
    {
        $out = [];
        $settled = "'successful','failed','rolled_back','canceled'";
        foreach (array_chunk($ids, 500) as $chunk) {
            $in = implode(',', array_fill(0, count($chunk), '?'));
            foreach ($this->sql->all(
                "SELECT deployment_id, MIN(CASE WHEN state <> 'draft' THEN updated_at END) AS started, MAX(updated_at) AS last, SUM(state NOT IN ($settled)) AS open_n FROM security_config_deployment_device WHERE client_id = ? AND deployment_id IN ($in) GROUP BY deployment_id",
                [$clientId, ...$chunk]
            ) as $r) {
                $out[(int) $r['deployment_id']] = ['started' => $r['started'] === null ? null : (string) $r['started'], 'finished' => (int) $r['open_n'] === 0 ? (string) $r['last'] : null];
            }
        }

        return $out;
    }

    /** @return list<array{device_id:int,wave:string,state:string,error:string,verified_hash:?string,previous_revision_id:?int}> */
    public function devices(?int $actorUserId, int $clientId, int $deploymentId): array
    {
        $this->gate->require();
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $rows = $this->sql->all('SELECT * FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? ORDER BY device_id', [$clientId, $deploymentId]);
        // the hash a device verified, and the revision it ran before, are the company's when that revision is a company-wide one: a department does not read them
        $own = $this->sql->val('SELECT r.client_id FROM security_config_deployment d JOIN security_config_revision r ON r.id = d.revision_id WHERE d.client_id = ? AND d.id = ?', [$clientId, $deploymentId]);
        $companyDep = $own !== null && $own !== false && (int) $own === 0;
        $prevIds = array_values(array_unique(array_filter(array_map(static fn (array $r): ?int => $r['previous_revision_id'] === null ? null : (int) $r['previous_revision_id'], $rows))));
        $companyPrev = [];
        foreach (array_chunk($prevIds, 500) as $chunk) {
            foreach ($this->sql->all('SELECT id FROM security_config_revision WHERE client_id = 0 AND id IN (' . implode(',', array_fill(0, count($chunk), '?')) . ')', $chunk) as $c) {
                $companyPrev[(int) $c['id']] = true;
            }
        }

        return array_map(static fn (array $r): array => ['device_id' => (int) $r['device_id'], 'wave' => (string) $r['wave'], 'state' => (string) $r['state'], 'error' => (string) $r['error'],
            'verified_hash' => $r['verified_hash'] === null || $companyDep ? null : (string) $r['verified_hash'],
            'previous_revision_id' => $r['previous_revision_id'] === null || isset($companyPrev[(int) $r['previous_revision_id']]) ? null : (int) $r['previous_revision_id']], $rows);
    }

    // ------------------------------------------------------------------ company-wide rollouts

    /**
     * Deploys a company-wide revision. It makes ONE DEPARTMENT DEPLOYMENT per department of the devices (owned by that department's `client_id`, pointing at the
     * company revision, tied together by the rollout id), so the device rows, the applied record, drift and the department's own views keep the device's real
     * department and a department sees nothing of the others. Everything happens in one transaction and under a lock on the profile: a second request for the same
     * profile (a double click, two people) finds the devices busy and changes nothing.
     *
     * A device is NOT included (and listed in `skipped` with a reason) when a more specific profile of the same provider (client, site, group, OS or device
     * layer) already applies to it, because the most specific layer wins and a company rollout must not overwrite it; or when it is still in an unfinished
     * deployment of this profile. The test devices are chosen for the whole company ({@see promoteRollout()} waits for them all); a department without one
     * waits for the company-wide promote. Needs `config.deploy` on the company subject ({@see ConfigAccess}).
     *
     * @param list<int> $deviceIds
     * @param list<int> $testDeviceIds
     * @return array{rollout_id:int,deployments:list<array{client_id:int,deployment_id:int,devices:int}>,skipped:list<array{device_id:int,reason:string}>}
     * @throws ConfigConflict when nothing is left to deploy (the devices left alone for a more specific profile are still recorded as such)
     */
    public function createRollout(ConfigActor $actor, int $revisionId, array $deviceIds, array $testDeviceIds = [], ?\DateTimeImmutable $scheduledAt = null): array
    {
        $this->gate->require();
        $this->access->requireCompany($actor->userId, SecurityAbility::CONFIG_DEPLOY);
        $scope = $this->company ?? throw new \LogicException('Company-wide configuration is not switched on.');
        $rev = $this->profiles->revision(0, $revisionId) ?? throw new \InvalidArgumentException('No such company-wide revision.');
        if (!$rev->intact()) {
            throw new \LogicException('The revision does not match its hash; it will not be deployed.');
        }
        if (!$this->approvals->profileExists(0, $revisionId)) {
            throw new \LogicException('The profile of this revision was deleted; the revision will not be deployed.');
        }
        $devices = self::ids($deviceIds);
        $tests = self::ids($testDeviceIds);
        if ($devices === [] || count($devices) > self::MAX_DEVICES) {
            throw new \InvalidArgumentException('A deployment targets 1 to ' . self::MAX_DEVICES . ' devices.');
        }
        if (array_diff($tests, $devices) !== []) {
            throw new \InvalidArgumentException('The test devices must be among the devices.');
        }
        $dept = $scope->departmentsOf($devices);
        if (array_diff($devices, array_keys($dept)) !== []) {
            throw new \InvalidArgumentException('A device is unknown.');
        }
        $byDept = [];
        foreach ($devices as $d) {
            $byDept[(int) $dept[$d]][] = $d;
        }
        foreach ($byDept as $c => $ids) {
            if ($c <= 0 || array_diff($ids, array_map('intval', ($this->deviceScope)($c, $ids))) !== []) {
                throw new \InvalidArgumentException('A device does not belong to a department.');
            }
        }
        $at = null;
        if ($scheduledAt !== null) {
            if ($scheduledAt->getTimestamp() <= $this->sql->time()) {
                throw new \InvalidArgumentException('The schedule must be in the future.');
            }
            $at = gmdate('Y-m-d H:i:s', $scheduledAt->getTimestamp());
        }

        $made = $this->atomically(function () use ($actor, $rev, $devices, $tests, $at, $byDept): array {
            $this->sql->one('SELECT id FROM security_config_profile WHERE client_id = 0 AND id = ? FOR UPDATE', [$rev->profileId])
                ?? throw new \LogicException('The profile of this revision was deleted; the revision will not be deployed.');
            $skipped = [];
            $busy = $this->busyDevices($rev->profileId, $devices);
            $over = $this->overriddenDevices($rev, $devices);
            $left = [];
            foreach ($devices as $d) {
                if (isset($over[$d])) {
                    $skipped[] = ['device_id' => $d, 'reason' => 'A more specific ' . $over[$d] . ' profile already applies to this device.'];
                } elseif (isset($busy[$d])) {
                    $skipped[] = ['device_id' => $d, 'reason' => 'The device is still in an unfinished deployment of this profile.'];
                } else {
                    $left[$d] = $d;
                }
            }
            $asked = count($tests);
            $tests = array_values(array_filter($tests, static fn (int $t): bool => isset($left[$t])));
            $now = $this->sql->utcNow();
            foreach ($devices as $d) {
                if (isset($over[$d])) {
                    $this->sql->run('INSERT INTO security_config_company_skip (profile_id, device_id, layer, created_at) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE layer = VALUES(layer), created_at = VALUES(created_at)', [$rev->profileId, $d, $over[$d], $now]);
                } elseif (isset($left[$d])) {
                    $this->sql->run('DELETE FROM security_config_company_skip WHERE profile_id = ? AND device_id = ?', [$rev->profileId, $d]);
                }
            }
            if ($left === []) {
                return ['none' => 'Nothing to deploy: every device already has a more specific profile or an unfinished deployment of this profile.'];
            }
            if ($asked > 0 && $tests === []) {
                // a canary was asked for and none of its devices can be used: do not silently turn it into a full rollout
                return ['none' => 'None of the test devices can be used (see the skipped devices); choose others.'];
            }
            $rolloutId = $this->sql->insert(
                'INSERT INTO security_config_rollout (revision_id, profile_id, created_by, created_by_role, created_at, canary) VALUES (?, ?, ?, ?, ?, ?)',
                [$rev->id, $rev->profileId, $actor->userId, $actor->role, $now, $asked > 0 ? 1 : 0]
            );
            $out = [];
            foreach ($byDept as $c => $ids) {
                $mine = array_values(array_filter($ids, static fn (int $d): bool => isset($left[$d])));
                if ($mine === []) {
                    continue;
                }
                $id = $this->insertDeployment($actor, (int) $c, $rev, $mine, array_values(array_intersect($tests, $mine)), $at, $rolloutId);
                $out[] = ['client_id' => (int) $c, 'deployment_id' => $id, 'devices' => count($mine)];
            }
            $this->audit->record(ConfigAudit::ROLLOUT_CREATED, $actor->userId, 'security_config_rollout', $rolloutId, 'Company-wide rollout created.', ['revision' => $rev->id, 'profile' => $rev->profileId, 'departments' => count($out), 'devices' => count($left), 'test_devices' => count($tests), 'skipped' => count($skipped), 'role' => $actor->role]);

            return ['rollout_id' => $rolloutId, 'deployments' => $out, 'skipped' => $skipped];
        });
        if (isset($made['none'])) {
            throw new ConfigConflict((string) $made['none']);   // after the commit, so the record of what was skipped stays
        }

        return $made;
    }

    /**
     * Devices of the list that are in an unfinished deployment (any department) of a revision of the profile.
     *
     * @param list<int> $devices
     * @return array<int,true>
     */
    private function busyDevices(int $profileId, array $devices, int $exceptDeploymentId = 0): array
    {
        $out = [];
        foreach (array_chunk($devices, 500) as $chunk) {
            $in = implode(',', array_fill(0, count($chunk), '?'));
            foreach ($this->sql->all(
                "SELECT DISTINCT dd.device_id FROM security_config_deployment_device dd JOIN security_config_deployment d ON d.id = dd.deployment_id JOIN security_config_revision r ON r.id = d.revision_id WHERE r.profile_id = ? AND dd.device_id IN ($in) AND dd.state NOT IN ('successful', 'failed', 'rolled_back', 'canceled') AND d.id <> ?",
                [$profileId, ...$chunk, $exceptDeploymentId]
            ) as $r) {
                $out[(int) $r['device_id']] = true;
            }
        }

        return $out;
    }

    /**
     * Devices that run, or are about to run, a profile of the same provider from a more specific layer than the company (client, site, group, OS or device):
     * the most specific layer wins, so a company rollout leaves them alone. Three things count: what was VERIFIED on the device (the applied record, the same
     * one drift uses), unless the deployment of THAT SAME revision was rolled back on the device afterwards (a failed newer revision that the agent restored, or a person's rollback to an older one, leaves the older revision on the device: the applied record names it and the device stays covered) or its profile is gone; and a deployment of such a profile that is
     * started but not finished (queued, offline or being applied), which would otherwise be overwritten minutes later.
     *
     * @param list<int> $devices
     * @return array<int,string> device id => the layer of the profile that applies
     */
    private function overriddenDevices(ConfigRevision $rev, array $devices): array
    {
        $out = [];
        foreach (array_chunk($devices, 500) as $chunk) {
            $in = implode(',', array_fill(0, count($chunk), '?'));
            foreach ($this->sql->all(
                "SELECT a.device_id, r.layer FROM security_config_applied a JOIN security_config_revision r ON r.id = a.revision_id JOIN security_config_profile p ON p.id = a.profile_id
                 WHERE a.device_id IN ($in) AND r.provider = ? AND r.layer <> 'company'
                 AND NOT EXISTS (SELECT 1 FROM security_config_deployment_device x JOIN security_config_deployment xd ON xd.id = x.deployment_id JOIN security_config_revision xr ON xr.id = xd.revision_id
                                 WHERE x.device_id = a.device_id AND xr.profile_id = a.profile_id AND x.state = 'rolled_back' AND xr.id = a.revision_id AND x.updated_at >= a.verified_at)
                 ORDER BY a.device_id",
                [...$chunk, $rev->provider]
            ) as $r) {
                $out[(int) $r['device_id']] = (string) $r['layer'];
            }
            foreach ($this->sql->all(
                "SELECT dd.device_id, r.layer FROM security_config_deployment_device dd JOIN security_config_deployment d ON d.id = dd.deployment_id JOIN security_config_revision r ON r.id = d.revision_id
                 JOIN security_config_profile p ON p.id = r.profile_id
                 WHERE dd.device_id IN ($in) AND r.provider = ? AND r.layer <> 'company' AND dd.state IN ('queued', 'offline', 'downloading', 'validating', 'applying', 'verifying')",
                [...$chunk, $rev->provider]
            ) as $r) {
                $out[(int) $r['device_id']] ??= (string) $r['layer'];
            }
        }

        return $out;
    }

    /**
     * The layer of the more specific profile that applies to (or is being deployed to) a device, null when none does. The dispatcher asks it right before it
     * sends a company-wide revision to a device, so a department profile started after the rollout was made is not overwritten.
     *
     * @internal
     */
    public function overriddenLayer(ConfigRevision $rev, int $deviceId): ?string
    {
        return $rev->clientId === 0 ? ($this->overriddenDevices($rev, [$deviceId])[$deviceId] ?? null) : null;
    }

    /**
     * The department deployments of a rollout. Company-wide right needed; nobody else learns how many departments there are.
     *
     * @return list<array{client_id:int,deployment_id:int,state:string,counts:array<string,int>}>
     */
    public function rolloutStatus(ConfigActor $actor, int $rolloutId, bool $evenWhenOff = false): array
    {
        $this->gate->require();
        $this->access->requireCompany($actor->userId, SecurityAbility::VIEW, $evenWhenOff);

        return $this->children($rolloutId, true);
    }

    /**
     * @return list<array{client_id:int,deployment_id:int,state:string,counts:array<string,int>}>
     */
    private function children(int $rolloutId, bool $withCounts): array
    {
        $rows = $this->sql->all('SELECT id, client_id, state FROM security_config_deployment WHERE rollout_id = ? ORDER BY client_id, id', [$rolloutId]);
        if ($rows === []) {
            throw new \InvalidArgumentException('No such rollout.');
        }
        $out = [];
        foreach ($rows as $r) {
            $counts = [];
            if ($withCounts) {
                foreach ($this->sql->all('SELECT state, COUNT(*) AS n FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? GROUP BY state', [(int) $r['client_id'], (int) $r['id']]) as $c) {
                    $counts[(string) $c['state']] = (int) $c['n'];
                }
            }
            $out[] = ['client_id' => (int) $r['client_id'], 'deployment_id' => (int) $r['id'], 'state' => $withCounts ? self::aggregate(DeploymentState::from((string) $r['state']), $counts)->value : (string) $r['state'], 'counts' => $counts];
        }

        return $out;
    }

    /**
     * Starts every department deployment of the rollout: awaiting approval while the revision is not approved (call again after it is), then the test wave
     * of the whole company; the rest waits for {@see promoteRollout()}. Returns the department deployments.
     *
     * @return list<array{client_id:int,deployment_id:int,state:string,counts:array<string,int>}>
     */
    public function startRollout(ConfigActor $actor, int $rolloutId): array
    {
        $this->gate->require();
        $this->access->requireCompany($actor->userId, SecurityAbility::CONFIG_DEPLOY);
        $kids = $this->children($rolloutId, false);
        $hasTest = $this->canary($rolloutId);   // test devices were asked for: only they go now, whatever happened to the group since
        $this->atomically(function () use ($actor, $kids, $hasTest): void {
            $this->rolling(function () use ($actor, $kids, $hasTest): void {
                foreach ($kids as $k) {
                    $this->startOne($actor, $k['client_id'], $k['deployment_id'], $hasTest);
                }
            });
        });

        return $this->children($rolloutId, true);
    }

    /**
     * Releases the main wave of every department, when the test devices of the whole company are done: at least one test device is `successful` and every
     * test device that is still in the group is `successful`. A test device that cannot report (offline, broken) is taken out of the group with
     * {@see removeTestDevice()}; it never blocks the company for ever, but a promote without one real success is refused.
     */
    public function promoteRollout(ConfigActor $actor, int $rolloutId): void
    {
        $this->gate->require();
        $this->access->requireCompany($actor->userId, SecurityAbility::CONFIG_DEPLOY);
        $this->atomically(function () use ($actor, $rolloutId): void {
            $ro = $this->sql->one('SELECT promoted_at FROM security_config_rollout WHERE id = ? FOR UPDATE', [$rolloutId]) ?? throw new \InvalidArgumentException('No such rollout.');
            if ($ro['promoted_at'] !== null) {
                throw new ConfigConflict('This rollout is already promoted.');
            }
            $kids = $this->children($rolloutId, false);
            foreach ($kids as $k) {
                if ($k['state'] !== DeploymentState::Queued->value) {
                    throw new ConfigConflict('Every department deployment must be started and running before the rest is released.');
                }
            }
            $tests = $this->sql->all("SELECT dd.state FROM security_config_deployment_device dd JOIN security_config_deployment d ON d.id = dd.deployment_id WHERE d.rollout_id = ? AND dd.wave = 'test'", [$rolloutId]);
            if ($tests === []) {
                throw new ConfigConflict('This rollout has no test devices left; at least one test device must be successful before the rest is released.');
            }
            foreach ($tests as $t) {   // the list is not empty, so one real success is there when no other state is
                if ($t['state'] !== DeploymentState::Successful->value) {
                    throw new ConfigConflict('Every test device must be successful, or be taken out of the test group with a reason, before the rest is released.');
                }
            }
            $now = $this->sql->utcNow();
            $this->sql->run('UPDATE security_config_rollout SET promoted_at = ? WHERE id = ?', [$now, $rolloutId]);
            $this->rolling(function () use ($actor, $kids, $now): void {
                foreach ($kids as $k) {
                    $this->sql->run('UPDATE security_config_deployment SET promoted_at = ?, updated_at = ? WHERE client_id = ? AND id = ?', [$now, $now, $k['client_id'], $k['deployment_id']]);
                    foreach ($this->sql->all("SELECT device_id FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? AND wave = 'main' AND state = 'draft'", [$k['client_id'], $k['deployment_id']]) as $r) {
                        $this->setDevice($k['client_id'], $k['deployment_id'], (int) $r['device_id'], DeploymentState::Queued, '', $actor->userId);
                    }
                }
            });
            $this->audit->record(ConfigAudit::ROLLOUT_PROMOTED, $actor->userId, 'security_config_rollout', $rolloutId, 'Company-wide rollout promoted.', ['rollout' => $rolloutId, 'departments' => count($kids), 'test_devices' => count($tests), 'role' => $actor->role]);
        });
    }

    /**
     * Takes a test device out of the test group (it becomes a main-wave device) with a recorded reason, so one device that cannot report does not hold the
     * company back for ever. Never the last one: a rollout that asked for test devices keeps at least one, otherwise taking them out would turn the test into a
     * full rollout; add another with {@see addTestDevice()} first, or cancel the rollout. Not allowed while the device is working, after it succeeded, after the
     * rollout was promoted or canceled. A device whose job was already sent keeps it, and its report is recorded; one that was queued but not sent goes back to
     * waiting for the release. Audited with the reason.
     *
     * A deadlock (or error 1020) is repeated up to four times when this call opens the transaction; inside a transaction the caller already opened it is NOT repeated and the exception goes up (see {@see atomically()}, which also says what an audit event's fan-out does on a repeated attempt).
     */
    public function removeTestDevice(ConfigActor $actor, int $rolloutId, int $deviceId, string $reason): void
    {
        $this->gate->require();
        $this->access->requireCompany($actor->userId, SecurityAbility::CONFIG_DEPLOY);
        $reason = trim($reason);
        if (mb_strlen($reason) < 3 || mb_strlen($reason) > 200) {
            throw new \InvalidArgumentException('A reason of 3 to 200 characters is required.');
        }
        // find the row without a lock and BEFORE the transaction (a read inside it would fix the snapshot a locked read of a changed row then fails against), then lock it by
        // its own key, the dispatcher's key and order; a join with FOR UPDATE would lock through another index first. A rollout's device never changes deployment.
        $found = $this->sql->one("SELECT dd.client_id, dd.deployment_id FROM security_config_deployment_device dd JOIN security_config_deployment d ON d.id = dd.deployment_id WHERE d.rollout_id = ? AND dd.device_id = ? AND dd.wave = 'test'", [$rolloutId, $deviceId])
            ?? throw new \InvalidArgumentException('No such test device in this rollout.');
        $this->atomically(function () use ($actor, $rolloutId, $deviceId, $reason, $found): void {
            $ro = $this->sql->one('SELECT promoted_at FROM security_config_rollout WHERE id = ? FOR UPDATE', [$rolloutId]) ?? throw new \InvalidArgumentException('No such rollout.');
            if ($ro['promoted_at'] !== null) {
                throw new ConfigConflict('This rollout is already promoted.');
            }
            $row = $this->sql->one("SELECT dd.client_id, dd.deployment_id, dd.state, d.state AS dep_state FROM security_config_deployment_device dd JOIN security_config_deployment d ON d.id = dd.deployment_id WHERE dd.client_id = ? AND dd.deployment_id = ? AND dd.device_id = ? AND dd.wave = 'test' FOR UPDATE", [(int) $found['client_id'], (int) $found['deployment_id'], $deviceId])
                ?? throw new \InvalidArgumentException('No such test device in this rollout.');
            $state = DeploymentState::from((string) $row['state']);
            if (DeploymentState::from((string) $row['dep_state']) === DeploymentState::Canceled) {
                throw new ConfigConflict('This rollout was canceled.');
            }
            if ($state === DeploymentState::Successful || $state->inFlight()) {
                throw new ConfigConflict('A test device that is working or has succeeded stays in the group (it is ' . $state->value . ').');
            }
            if ((int) $this->sql->val("SELECT COUNT(*) FROM security_config_deployment_device dd JOIN security_config_deployment d ON d.id = dd.deployment_id WHERE d.rollout_id = ? AND dd.wave = 'test'", [$rolloutId]) <= 1) {
                throw new ConfigConflict('This is the last test device of the rollout. Add another test device first, or cancel the rollout: without one the rest would be released with no real success.');
            }
            $client = (int) $row['client_id'];
            $dep = (int) $row['deployment_id'];
            $now = $this->sql->utcNow();
            $this->sql->run("UPDATE security_config_deployment_device SET wave = 'main', updated_at = ? WHERE client_id = ? AND deployment_id = ? AND device_id = ? AND wave = 'test'", [$now, $client, $dep, $deviceId]);
            if ($state === DeploymentState::Queued && !$this->wasSent($client, $dep, $deviceId, true)) {
                // released to the dispatcher but nothing sent yet: it now waits for the release of the main wave like every other main device
                $this->sql->run("UPDATE security_config_deployment_device SET state = 'draft', updated_at = ? WHERE client_id = ? AND deployment_id = ? AND device_id = ? AND state = 'queued'", [$now, $client, $dep, $deviceId]);
            }
            $this->audit->record(ConfigAudit::ROLLOUT_TEST_REMOVED, $actor->userId, 'security_config_rollout', $rolloutId, 'Test device taken out of the test group.', ['rollout' => $rolloutId, 'device' => $deviceId, 'state' => $state->value, 'reason' => $reason, 'role' => $actor->role]);
        });
    }

    /**
     * Puts a device that still waits for the release (a main-wave device that was not sent anything) into the test group, so a rollout whose test devices cannot
     * answer can test on another one. Before the promote only; if the rollout is running the device is queued at once. Audited.
     */
    public function addTestDevice(ConfigActor $actor, int $rolloutId, int $deviceId): void
    {
        $this->gate->require();
        $this->access->requireCompany($actor->userId, SecurityAbility::CONFIG_DEPLOY);
        $this->atomically(function () use ($actor, $rolloutId, $deviceId): void {
            $ro = $this->sql->one('SELECT promoted_at FROM security_config_rollout WHERE id = ? FOR UPDATE', [$rolloutId]) ?? throw new \InvalidArgumentException('No such rollout.');
            if ($ro['promoted_at'] !== null) {
                throw new ConfigConflict('This rollout is already promoted.');
            }
            $row = $this->sql->one("SELECT dd.client_id, dd.deployment_id, dd.state, dd.wave, d.state AS dep_state FROM security_config_deployment_device dd JOIN security_config_deployment d ON d.id = dd.deployment_id WHERE d.rollout_id = ? AND dd.device_id = ?", [$rolloutId, $deviceId])
                ?? throw new \InvalidArgumentException('No such device in this rollout.');
            $dep = DeploymentState::from((string) $row['dep_state']);
            if ($dep === DeploymentState::Canceled) {
                throw new ConfigConflict('This rollout was canceled.');
            }
            if ($row['wave'] !== 'main' || $row['state'] !== DeploymentState::Draft->value) {
                throw new ConfigConflict('Only a device that still waits for the release can be added to the test group.');
            }
            $client = (int) $row['client_id'];
            $id = (int) $row['deployment_id'];
            $this->sql->run("UPDATE security_config_deployment_device SET wave = 'test', updated_at = ? WHERE client_id = ? AND deployment_id = ? AND device_id = ? AND wave = 'main'", [$this->sql->utcNow(), $client, $id, $deviceId]);
            if ($dep === DeploymentState::Queued) {
                $this->rolling(fn () => $this->setDevice($client, $id, $deviceId, DeploymentState::Queued, '', $actor->userId));
            }
            $this->sql->run('UPDATE security_config_rollout SET canary = 1 WHERE id = ?', [$rolloutId]);
            $this->audit->record(ConfigAudit::ROLLOUT_TEST_ADDED, $actor->userId, 'security_config_rollout', $rolloutId, 'Device added to the test group.', ['rollout' => $rolloutId, 'device' => $deviceId, 'role' => $actor->role]);
        });
    }

    /**
     * Cancels what has not reached a device yet in every department deployment of the rollout. A rollback of one of its devices goes on, because it undoes the rollout:
     * {@see openRollbacks()} lists those, {@see cancel()} ends one.
     * A deadlock (or error 1020) is repeated up to four times when this call opens the transaction; inside a transaction the caller already opened it is NOT repeated and the exception goes up (see {@see atomically()}, which also says what an audit event's fan-out does on a repeated attempt).
     */
    public function cancelRollout(ConfigActor $actor, int $rolloutId): void
    {
        $this->gate->require();
        $this->access->requireCompany($actor->userId, SecurityAbility::CONFIG_DEPLOY, true);   // ending what runs stays possible when the host switch goes off
        $kids = $this->children($rolloutId, false);
        $this->atomically(function () use ($actor, $kids): void {
            // every device row of every deployment that will be cancelled is locked first, in one order (department, deployment, device), before anything is read inside the
            // transaction: a read fixes the snapshot, and a locked read of a row that another connection changed since then fails on MariaDB 11.6 and later (error 1020)
            $open = array_values(array_filter($kids, static fn (array $k): bool => !DeploymentState::from($k['state'])->isTerminal()));
            usort($open, static fn (array $a, array $b): int => [$a['client_id'], $a['deployment_id']] <=> [$b['client_id'], $b['deployment_id']]);
            foreach ($open as $k) {
                $this->sql->all('SELECT device_id FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? ORDER BY device_id FOR UPDATE', [$k['client_id'], $k['deployment_id']]);
            }
            $this->rolling(function () use ($actor, $kids): void {
                foreach ($kids as $k) {
                    if (!DeploymentState::from($k['state'])->isTerminal()) {
                        $this->cancel($actor, $k['client_id'], $k['deployment_id']);
                    }
                }
            });
        });
    }

    /**
     * The rollbacks of devices of this rollout that are not finished: deployments of their own, which cancelling the rollout does not end.
     *
     * @return list<array{client_id:int,deployment_id:int,device_id:int,state:string}>
     */
    public function openRollbacks(ConfigActor $actor, int $rolloutId): array
    {
        $this->gate->require();
        $this->access->requireCompany($actor->userId, SecurityAbility::VIEW, true);

        return array_map(static fn (array $r): array => ['client_id' => (int) $r['client_id'], 'deployment_id' => (int) $r['id'], 'device_id' => (int) $r['device_id'], 'state' => (string) $r['state']], $this->sql->all(
            'SELECT b.client_id, b.id, dd.device_id, dd.state FROM security_config_deployment d JOIN security_config_deployment b ON b.rollback_of = d.id AND b.client_id = d.client_id
             JOIN security_config_deployment_device dd ON dd.client_id = b.client_id AND dd.deployment_id = b.id
             WHERE d.rollout_id = ? AND dd.state NOT IN (\'successful\', \'failed\', \'rolled_back\', \'canceled\') ORDER BY b.id, dd.device_id',
            [$rolloutId]
        ));
    }

    /** Puts a failed or offline device of the rollout back in the queue (a person's decision). */
    public function retryRolloutDevice(ConfigActor $actor, int $rolloutId, int $deviceId): void
    {
        $this->gate->require();
        $this->access->requireCompany($actor->userId, SecurityAbility::CONFIG_DEPLOY);
        $k = $this->childOfDevice($rolloutId, $deviceId);
        $this->rolling(fn () => $this->retry($actor, $k['client_id'], $k['deployment_id'], $deviceId));
    }

    /**
     * Rolls a device of the rollout back to the revision it ran before, as a new department deployment (already started).
     *
     * @return array{client_id:int,deployment_id:int}
     */
    public function rollbackRolloutDevice(ConfigActor $actor, int $rolloutId, int $deviceId): array
    {
        $this->gate->require();
        $this->access->requireCompany($actor->userId, SecurityAbility::CONFIG_DEPLOY, true);   // undoing stays possible when the host switch goes off
        $k = $this->childOfDevice($rolloutId, $deviceId);

        return ['client_id' => $k['client_id'], 'deployment_id' => (int) $this->rolling(fn () => $this->requestRollback($actor, $k['client_id'], $k['deployment_id'], $deviceId))];
    }

    /** @return array{client_id:int,deployment_id:int} */
    private function childOfDevice(int $rolloutId, int $deviceId): array
    {
        $r = $this->sql->one('SELECT dd.client_id, dd.deployment_id FROM security_config_deployment_device dd JOIN security_config_deployment d ON d.id = dd.deployment_id WHERE d.rollout_id = ? AND dd.device_id = ?', [$rolloutId, $deviceId])
            ?? throw new \InvalidArgumentException('No such device in this rollout.');

        return ['client_id' => (int) $r['client_id'], 'deployment_id' => (int) $r['deployment_id']];
    }

    /**
     * The devices that the company-wide profile does not cover yet: a device that was never deployed to, runs an older revision, or moved to another department
     * (its applied record is under the old one), plus the devices a more specific profile overrides (reason `more_specific`, covered on purpose) and the devices a
     * rollout left alone for such a profile that no longer applies (it was removed or rolled back: reason `more_specific_gone`, nothing covers them now). Deploy
     * the ones that are `not_deployed`, `older_revision` or `more_specific_gone` with {@see createRollout()}. Needs the company-wide view right.
     *
     * @return list<array{device_id:int,client_id:int,reason:string}> reason: not_deployed, older_revision, more_specific, more_specific_gone
     */
    public function uncovered(ConfigActor $actor, int $profileId, int $limit = 5000): array
    {
        $this->gate->require();
        $this->access->requireCompany($actor->userId, SecurityAbility::VIEW);
        $scope = $this->company ?? throw new \LogicException('Company-wide configuration is not switched on.');
        $latest = $this->sql->one(
            "SELECT r.id, r.provider FROM security_config_revision r JOIN security_config_approval a ON a.client_id = r.client_id AND a.revision_id = r.id WHERE r.client_id = 0 AND r.profile_id = ? AND a.status IN ('approved', 'not_required') ORDER BY r.number DESC LIMIT 1",
            [$profileId]
        );
        if ($latest === null) {
            return [];
        }
        $rev = $this->profiles->revision(0, (int) $latest['id']) ?? throw new \LogicException('The revision is missing.');
        $devices = $scope->devices(max(1, min(20000, $limit)));
        $out = [];
        $ids = array_map('intval', array_keys($devices));
        $over = $this->overriddenDevices($rev, $ids);
        foreach ($devices as $d => $c) {
            $d = (int) $d;
            $applied = $this->sql->val('SELECT revision_id FROM security_config_applied WHERE client_id = ? AND device_id = ? AND profile_id = ?', [(int) $c, $d, $profileId]);
            if ($applied !== null && $applied !== false && (int) $applied === $rev->id) {
                continue;
            }
            $was = $this->sql->one('SELECT layer FROM security_config_company_skip WHERE profile_id = ? AND device_id = ?', [$profileId, $d]);
            $reason = isset($over[$d]) ? 'more_specific' : ($was !== null ? 'more_specific_gone' : ($applied === null || $applied === false ? 'not_deployed' : 'older_revision'));
            $out[] = ['device_id' => $d, 'client_id' => (int) $c, 'reason' => $reason];
        }

        return $out;
    }

    /**
     * What a department person may do with a deployment: a deployment of a company-wide revision belongs to its rollout and to the company-wide right, so a
     * person with the right on this department only is refused (the message names nothing of the other departments). Everything else as before.
     */
    private function requireDeploy(ConfigActor $actor, int $clientId, int $deploymentId, bool $cancel = false): void
    {
        if ($this->viaRollout) {
            return;   // a rollout method checked the company-wide right
        }
        $this->access->require($actor->userId, SecurityAbility::CONFIG_DEPLOY, $clientId);
        $dep = $this->sql->one('SELECT revision_id, rollback_of FROM security_config_deployment WHERE client_id = ? AND id = ?', [$clientId, $deploymentId]);
        if ($dep !== null && $this->sql->one('SELECT id FROM security_config_revision WHERE client_id = 0 AND id = ?', [(int) $dep['revision_id']]) !== null) {
            if ($cancel && $dep['rollback_of'] !== null) {
                try {
                    $this->access->requireCompany($actor->userId, SecurityAbility::CONFIG_DEPLOY, true);   // ending what runs stays possible when the host switch goes off

                    return;
                } catch (\RivetCore\Contracts\AccessDenied) {
                    // the same answer as for every other action below
                }
            }
            throw new ConfigConflict('This deployment is part of the company-wide configuration. Only a person with access to all departments changes it.');
        }
    }

    /** Whether test devices were asked for when the rollout was made (or added since): the main wave then waits for a real success. */
    private function canary(int $rolloutId): bool
    {
        $row = $this->sql->one('SELECT canary FROM security_config_rollout WHERE id = ?', [$rolloutId])
            ?? throw new ConfigConflict('The record of this rollout is missing, so it is unknown whether test devices come first. Cancel it and make a new one.');

        return (int) $row['canary'] === 1;
    }

    /**
     * A main-wave device of a deployment that has a test wave and is not promoted yet waits for the release, whatever else happens (a rollout that asked for test
     * devices keeps waiting even when its group is empty).
     *
     * @param array<string,mixed> $dep
     * @param array<string,mixed> $row
     */
    private function waitsForRelease(array $dep, array $row): bool
    {
        if ($row['wave'] !== 'main' || $dep['promoted_at'] !== null) {
            return false;
        }
        if ($dep['rollout_id'] !== null) {
            return $this->canary((int) $dep['rollout_id']);
        }

        return (int) $this->sql->val("SELECT COUNT(*) FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? AND wave = 'test'", [(int) $dep['client_id'], (int) $dep['id']]) > 0;
    }

    /** Whether the host has already sent this device the jobs of the deployment (the ledger row exists), whatever has come back since. */
    private function wasSent(int $clientId, int $deploymentId, int $deviceId, bool $lock = false): bool
    {
        return (int) $this->sql->val("SELECT COUNT(*) FROM security_config_job WHERE client_id = ? AND kind = 'apply' AND deployment_id = ? AND device_id = ?" . ($lock ? ' FOR UPDATE' : ''), [$clientId, $deploymentId, $deviceId]) > 0;
    }

    /** A company-wide profile is never put on a device that is in another unfinished deployment of the same profile (a retry or a rollback included). */
    private function requireNotBusy(int $clientId, int $revisionId, int $deviceId, int $exceptDeploymentId = 0): void
    {
        $rev = $this->sql->one('SELECT profile_id, client_id FROM security_config_revision WHERE id = ?', [$revisionId]);
        if ($rev !== null && (int) $rev['client_id'] === 0 && isset($this->busyDevices((int) $rev['profile_id'], [$deviceId], $exceptDeploymentId)[$deviceId])) {
            throw new ConfigConflict('The device is still in an unfinished deployment of this profile.');
        }
    }

    /** @internal Whether the host switch for company-wide configuration is on (the dispatcher sends nothing from a company revision while it is off). */
    public function companyEnabled(): bool
    {
        return $this->access->companyEnabled();
    }

    /**
     * A transaction that is done again, up to four times in all, when the database picked it as the victim of a deadlock or refused it for a row changed since its snapshot (see {@see TransactionGuard}; it was rolled back whole, nothing is
     * half done). Only the call that opens the transaction repeats it: inside any transaction that is already open (this service's own outer one, or the caller's, found
     * with {@see Sql::inTransaction()}) the work joins it and a deadlock goes up as an exception, because nothing can be repeated there without losing the caller's writes.
     * The fan-out of the audit events (webhooks, automation rules and chat of an {@see \RivetCore\Audit\AuditService} with an `afterLog`) waits for the commit, so an attempt
     * that is rolled back announces nothing. A transaction of the caller holds nothing back: there the fan-out runs when the event is written.
     *
     * @template T
     * @param callable(): T $f
     * @return T
     */
    private function atomically(callable $f): mixed
    {
        if ($this->txDepth > 0) {
            return $this->sql->transaction($f);   // inside this service's own transaction: only the outermost call repeats
        }
        $this->txDepth++;
        try {
            return TransactionGuard::run($this->sql->database(), $f, $this->audit->service());
        } finally {
            $this->txDepth--;
        }
    }

    private function rolling(callable $f): mixed
    {
        $was = $this->viaRollout;
        $this->viaRollout = true;
        try {
            return $f();
        } finally {
            $this->viaRollout = $was;
        }
    }

    // ------------------------------------------------------------------ internals

    /** @return array<string,mixed> */
    private function deployment(int $clientId, int $id): array
    {
        return $this->sql->one('SELECT * FROM security_config_deployment WHERE client_id = ? AND id = ?', [$clientId, $id]) ?? throw new \InvalidArgumentException('No such deployment for this client.');
    }

    /** @return array<string,mixed> */
    private function deviceRow(int $clientId, int $deploymentId, int $deviceId): array
    {
        return $this->sql->one('SELECT * FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? AND device_id = ?', [$clientId, $deploymentId, $deviceId])
            ?? throw new \InvalidArgumentException('No such device in this deployment.');
    }

    private function moveDeployment(int $clientId, int $id, DeploymentState $from, DeploymentState $to, ?int $userId, string $role): void
    {
        $from->assertCanGoTo($to);
        $n = $this->sql->run('UPDATE security_config_deployment SET state = ?, updated_at = ? WHERE client_id = ? AND id = ? AND state = ?', [$to->value, $this->sql->utcNow(), $clientId, $id, $from->value]);
        if ($n !== 1) {
            throw new \LogicException('The deployment changed meanwhile.');
        }
        $this->audit->record(ConfigAudit::DEPLOYMENT_STATE_CHANGED, $userId, 'security_config_deployment', $id, 'Deployment ' . $from->value . ' to ' . $to->value . '.', ['client_id' => $clientId, 'from' => $from->value, 'to' => $to->value, 'role' => $role]);
    }

    /** Moves the rows of a wave (null: all) that can legally go to $to; with $skipIllegal the others (in flight, settled) are left alone. */
    private function moveDevices(int $clientId, int $deploymentId, ?string $wave, DeploymentState $to, ?int $userId, bool $skipIllegal = false): void
    {
        $sql = 'SELECT device_id, state FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ?';
        $p = [$clientId, $deploymentId];
        if ($wave !== null) {
            $sql .= ' AND wave = ?';
            $p[] = $wave;
        }
        foreach ($this->sql->all($sql, $p) as $r) {
            $from = DeploymentState::from((string) $r['state']);
            if ($skipIllegal && !$from->canGoTo($to)) {
                continue;
            }
            if ($skipIllegal && $from->inFlight()) {
                continue;
            }
            $this->setDevice($clientId, $deploymentId, (int) $r['device_id'], $to, '', $userId);
        }
    }

    private function setDevice(int $clientId, int $deploymentId, int $deviceId, DeploymentState $to, string $error, ?int $userId, ?string $verifiedHash = null): void
    {
        $row = $this->deviceRow($clientId, $deploymentId, $deviceId);
        $from = DeploymentState::from((string) $row['state']);
        $from->assertCanGoTo($to);
        $n = $this->sql->run(
            'UPDATE security_config_deployment_device SET state = ?, error = ?, verified_hash = ?, updated_at = ? WHERE client_id = ? AND deployment_id = ? AND device_id = ? AND state = ?',
            [$to->value, mb_substr($error, 0, 300), $verifiedHash ?? ($to === DeploymentState::Successful ? null : $row['verified_hash']), $this->sql->utcNow(), $clientId, $deploymentId, $deviceId, $from->value]
        );
        if ($n !== 1) {
            throw new \LogicException('The device changed meanwhile.');
        }
        $this->audit->record(ConfigAudit::DEVICE_STATE_CHANGED, $userId, 'security_config_deployment', $deploymentId, 'Device ' . $from->value . ' to ' . $to->value . '.', ['client_id' => $clientId, 'device' => $deviceId, 'from' => $from->value, 'to' => $to->value]);
    }

    /**
     * @param list<int> $ids
     * @return list<int>
     */
    private static function ids(array $ids): array
    {
        $out = [];
        foreach ($ids as $i) {
            if (!is_int($i) || $i <= 0) { // @phpstan-ignore function.alreadyNarrowedType
                throw new \InvalidArgumentException('Device ids are positive integers.');
            }
            $out[$i] = $i;
        }

        return array_values($out);
    }
}
