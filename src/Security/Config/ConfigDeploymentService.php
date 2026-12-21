<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\DeployStep;
use RivetCore\Security\ProviderRegistry;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityAccess;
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

    private readonly SecurityAccess $access;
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
    ) {
        $this->gate = $gate ?? ConfigGate::closed();
        $this->access = new SecurityAccess($policy);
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
        $this->access->require($actor->userId, SecurityAbility::CONFIG_DEPLOY, $clientId);
        $rev = $this->profiles->revision($clientId, $revisionId) ?? throw new \InvalidArgumentException('No such revision for this client.');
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

        return $this->sql->transaction(function () use ($actor, $clientId, $rev, $devices, $tests, $at): int {
            $now = $this->sql->utcNow();
            $id = $this->sql->insert(
                "INSERT INTO security_config_deployment (client_id, revision_id, state, scheduled_at, created_by, created_at, updated_at) VALUES (?, ?, 'draft', ?, ?, ?, ?)",
                [$clientId, $rev->id, $at, $actor->userId, $now, $now]
            );
            foreach ($devices as $d) {
                $prev = $this->sql->val('SELECT revision_id FROM security_config_applied WHERE client_id = ? AND device_id = ? AND profile_id = ?', [$clientId, $d, $rev->profileId]);
                $this->sql->run(
                    "INSERT INTO security_config_deployment_device (client_id, deployment_id, device_id, wave, state, previous_revision_id, updated_at) VALUES (?, ?, ?, ?, 'draft', ?, ?)",
                    [$clientId, $id, $d, in_array($d, $tests, true) ? 'test' : 'main', $prev === null || $prev === false ? null : (int) $prev, $now]
                );
            }
            $this->audit->record(ConfigAudit::DEPLOYMENT_CREATED, $actor->userId, 'security_config_deployment', $id, 'Deployment created.', ['client_id' => $clientId, 'revision' => $rev->id, 'devices' => count($devices), 'test_devices' => count($tests), 'scheduled' => $at, 'role' => $actor->role]);

            return $id;
        });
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
        if ($rev->layer === ConfigLayer::CLIENT) {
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
        $this->access->require($actor->userId, SecurityAbility::CONFIG_DEPLOY, $clientId);

        return $this->sql->transaction(function () use ($actor, $clientId, $deploymentId): DeploymentState {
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
            $hasTest = (int) $this->sql->val("SELECT COUNT(*) FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? AND wave = 'test'", [$clientId, $deploymentId]) > 0;
            $this->moveDevices($clientId, $deploymentId, $hasTest ? 'test' : null, $to, $actor->userId);

            return $to;
        });
    }

    /** Moves scheduled deployments whose time has come to queued. A system call (cron). Returns how many. */
    public function releaseDue(int $clientId): int
    {
        $this->gate->require();
        $n = 0;
        $rows = $this->sql->all("SELECT id FROM security_config_deployment WHERE client_id = ? AND state = 'scheduled' AND scheduled_at <= ? ORDER BY id LIMIT 200", [$clientId, $this->sql->utcNow()]);
        foreach ($rows as $r) {
            $id = (int) $r['id'];
            $this->sql->transaction(function () use ($clientId, $id, &$n): void {
                $this->moveDeployment($clientId, $id, DeploymentState::Scheduled, DeploymentState::Queued, null, 'system');
                $hasTest = (int) $this->sql->val("SELECT COUNT(*) FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? AND wave = 'test'", [$clientId, $id]) > 0;
                $this->moveDevices($clientId, $id, $hasTest ? 'test' : null, DeploymentState::Queued, null);
                $n++;
            });
        }

        return $n;
    }

    /** Releases the main wave after every test device is successful. */
    public function promote(ConfigActor $actor, int $clientId, int $deploymentId): void
    {
        $this->gate->require();
        $this->access->require($actor->userId, SecurityAbility::CONFIG_DEPLOY, $clientId);
        $this->sql->transaction(function () use ($actor, $clientId, $deploymentId): void {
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

    /** Cancels what has not reached a device yet; a device that is already working finishes and reports. */
    public function cancel(ConfigActor $actor, int $clientId, int $deploymentId): void
    {
        $this->gate->require();
        $this->access->require($actor->userId, SecurityAbility::CONFIG_DEPLOY, $clientId);
        $this->sql->transaction(function () use ($actor, $clientId, $deploymentId): void {
            $dep = $this->deployment($clientId, $deploymentId);
            $this->moveDeployment($clientId, $deploymentId, DeploymentState::from((string) $dep['state']), DeploymentState::Canceled, $actor->userId, $actor->role);
            $this->moveDevices($clientId, $deploymentId, null, DeploymentState::Canceled, $actor->userId, true);
        });
    }

    /** Puts a failed device back in the queue (a person's decision). */
    public function retry(ConfigActor $actor, int $clientId, int $deploymentId, int $deviceId): void
    {
        $this->gate->require();
        $this->access->require($actor->userId, SecurityAbility::CONFIG_DEPLOY, $clientId);
        $this->sql->transaction(function () use ($actor, $clientId, $deploymentId, $deviceId): void {
            $dep = $this->deployment($clientId, $deploymentId);
            if ($dep['state'] !== DeploymentState::Queued->value) {
                throw new \LogicException('Only a started deployment can retry a device.');
            }
            $row = $this->deviceRow($clientId, $deploymentId, $deviceId);
            if (!in_array($row['state'], [DeploymentState::Failed->value, DeploymentState::Offline->value], true)) {
                throw new \LogicException('Only a failed or offline device can be retried (it is ' . $row['state'] . ').');
            }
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
        $this->access->require($actor->userId, SecurityAbility::CONFIG_DEPLOY, $clientId);

        return $this->sql->transaction(function () use ($actor, $clientId, $deploymentId, $deviceId): int {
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
            $id = $this->create($actor, $clientId, $prev, [$deviceId]);
            $this->sql->run('UPDATE security_config_deployment SET rollback_of = ? WHERE client_id = ? AND id = ?', [$deploymentId, $clientId, $id]);
            $this->start($actor, $clientId, $id);

            return $id;
        });
    }

    /**
     * The agent moves a device along: queued, downloading, validating, applying, verifying, offline, failed. Never `successful` (that needs the verification record)
     * and never a person's states. `$error` is required for `failed`.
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
        $this->sql->transaction(function () use ($clientId, $deploymentId, $deviceId, $to, $error): void {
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
            if ($row['wave'] === 'main' && $dep['promoted_at'] === null
                && (int) $this->sql->val("SELECT COUNT(*) FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? AND wave = 'test'", [$clientId, $deploymentId]) > 0) {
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

        return $this->sql->transaction(function () use ($clientId, $deploymentId, $deviceId, $reportedHash, $healthy, $detail): DeploymentState {
            $dep = $this->deployment($clientId, $deploymentId);
            $rev = $this->profiles->revision($clientId, (int) $dep['revision_id']) ?? throw new \LogicException('The deployment\'s revision is missing.');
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
        $this->sql->transaction(function () use ($clientId, $deploymentId, $deviceId, $reportedHash): void {
            $row = $this->deviceRow($clientId, $deploymentId, $deviceId);
            if ($row['state'] !== DeploymentState::Failed->value) {
                throw new \LogicException('Only a failed device records a rollback (it is ' . $row['state'] . ').');
            }
            $note = '';
            $reported = strtolower(trim($reportedHash));
            if ($row['previous_revision_id'] !== null) {
                $prev = $this->profiles->revision($clientId, (int) $row['previous_revision_id']);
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
        $rev = $this->profiles->revision($clientId, (int) $dep['revision_id']) ?? throw new \LogicException('The deployment\'s revision is missing.');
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
    public function plan(int $clientId, int $deploymentId, int $deviceId): array
    {
        $this->gate->require();
        $dep = $this->deployment($clientId, $deploymentId);
        $this->deviceRow($clientId, $deploymentId, $deviceId);
        $rev = $this->profiles->revision($clientId, (int) $dep['revision_id']) ?? throw new \LogicException('The deployment\'s revision is missing.');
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
        $join = 'FROM security_config_deployment d LEFT JOIN security_config_revision r ON r.client_id = d.client_id AND r.id = d.revision_id WHERE d.client_id = ?';
        $cols = 'd.id, d.revision_id, r.profile_id, r.content_hash, d.state, d.rollback_of, d.scheduled_at, d.promoted_at, d.created_by, d.created_at, d.updated_at';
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

        return array_map(static fn (array $r): array => ['device_id' => (int) $r['device_id'], 'wave' => (string) $r['wave'], 'state' => (string) $r['state'], 'error' => (string) $r['error'],
            'verified_hash' => $r['verified_hash'] === null ? null : (string) $r['verified_hash'], 'previous_revision_id' => $r['previous_revision_id'] === null ? null : (int) $r['previous_revision_id']],
            $this->sql->all('SELECT * FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? ORDER BY device_id', [$clientId, $deploymentId]));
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
