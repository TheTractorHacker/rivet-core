<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

use RivetCore\Database\TransactionGuard;
use RivetCore\Rmm\Job\JobService;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\SecurityAudit;

/**
 * Takes a configuration deployment (and a drift check) to the agents and brings what they report back: the host-side half of the signed jobs of
 * {@see ConfigAgentJobs}.
 *
 *  - {@see dispatchDeployment()}: for every device of a started deployment that is `queued`, one signed `sec_config_apply` job per managed file of the revision's
 *    provider, through {@see JobService::create()} (the same path as every other job). A device that already has unfinished jobs for the deployment is skipped, so
 *    calling it again (the start route, the scheduler) never queues twice. A device whose revision cannot be sent (a provider the agent cannot configure, a body
 *    that is not JSON, a secret in the revision, an agent that does not support the job) is marked `failed` with the reason; a refusal that may pass (the `jobs` or
 *    execution switch is off) leaves it `queued` for the next pass.
 *  - {@see onJobFinished()} and {@see sweep()}: once EVERY job of a device's batch has finished, the outputs go to {@see ConfigDeploymentService::recordAgentReports()}
 *    (apply) or {@see ConfigDriftDetector::reportAgentFiles()} (hash). A job that ended without a report of the agent (timed out, expired, cancelled, refused,
 *    failed) fails the deployment device with that reason; for a drift check it says nothing about the device and reports nothing.
 *  - {@see checkDrift()}: one `sec_config_hash` job per managed file for each device and profile with a verified baseline.
 *
 * Everything is a no-op while the `config_management` switch is off. Every statement filters on `client_id`. A job is recorded in `security_config_job` BEFORE it
 * is created, in one transaction with it, so a result can never arrive for a job the ledger does not know. Nothing a device reported is logged; errors are logged by class.
 *
 * @api
 */
final class ConfigAgentDispatcher
{
    /** Final states of an `endpoint_agent_jobs` row. */
    private const FINAL = ['succeeded', 'failed', 'timed_out', 'cancelled', 'expired', 'refused'];
    /** An unfinished drift job older than this is forgotten (the device never answered), so a new check can be queued. */
    private const STALE_HASH_S = 86400;

    /**
     * @param \Closure(int):?array<string,mixed> $deviceLookup device id => device row (as {@see JobService::create()} wants it), null when unknown
     * @param (\Closure(int):list<string>)|null $deviceCapabilities device id => the capabilities its agent announced. Without it Core can not know that an agent keeps
     *        the privilege-dropping directive of a file it replaces ({@see ConfigAgentJobs::CAP_PRESERVE}), so no Linux file is sent
     */
    public function __construct(
        private readonly Sql $sql,
        private readonly ConfigGate $gate,
        private readonly JobService $jobs,
        private readonly ConfigProfileStore $profiles,
        private readonly ConfigDeploymentService $deployments,
        private readonly ConfigDriftDetector $drift,
        private readonly \Closure $deviceLookup,
        private readonly SecurityAudit $audit = new SecurityAudit(),
        private readonly ?\Closure $deviceCapabilities = null,
    ) {
    }

    // ------------------------------------------------------------------ deployments

    /**
     * Queues the apply jobs of the `queued` devices of one started deployment. A deployment that is not `queued` (draft, awaiting approval, scheduled, canceled)
     * queues nothing.
     *
     * @return array{queued:int,failed:int,deferred:int,pending:int} devices given jobs, devices failed, devices left for the next pass, devices that already have jobs
     */
    public function dispatchDeployment(int $clientId, int $deploymentId, ?int $byUserId = null): array
    {
        $out = ['queued' => 0, 'failed' => 0, 'deferred' => 0, 'pending' => 0];
        if (!$this->gate->isOn()) {
            return $out;
        }
        $dep = $this->sql->one('SELECT revision_id, state, rollback_of FROM security_config_deployment WHERE client_id = ? AND id = ?', [$clientId, $deploymentId]);
        if ($dep === null || $dep['state'] !== DeploymentState::Queued->value) {
            return $out;
        }
        $rev = $this->profiles->revision($clientId, (int) $dep['revision_id'], true);
        if ($rev !== null && $this->sql->one('SELECT id FROM security_config_profile WHERE client_id = ? AND id = ?', [$rev->clientId, $rev->profileId]) === null) {
            return $out;   // the profile was deleted after the deployment started: nothing more is sent from it (cancel the deployment)
        }
        if ($rev !== null && $rev->clientId === 0 && $dep['rollback_of'] === null && !$this->deployments->companyEnabled()) {
            return $out;   // the host switched company-wide configuration off: what is queued stays queued (it can be cancelled); only a rollback, which undoes, is still sent
        }
        $devices = $this->sql->all("SELECT device_id FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? AND state = 'queued' ORDER BY device_id LIMIT " . ConfigDeploymentService::MAX_DEVICES, [$clientId, $deploymentId]);
        foreach ($devices as $d) {
            $deviceId = (int) $d['device_id'];
            try {
                $r = $this->dispatchDevice($clientId, $deploymentId, $deviceId, $rev, $byUserId);
            } catch (\Throwable $e) {
                $r = 'deferred';
                error_log('security config dispatch: ' . get_class($e));
            }
            ++$out[$r];
        }

        return $out;
    }

    /**
     * Queues what is due for every started deployment (what the start route or the scheduled release moved to `queued`, and anything an earlier pass deferred).
     *
     * @return int devices given jobs
     */
    public function dispatchQueued(int $limit = 200): int
    {
        if (!$this->gate->isOn()) {
            return 0;
        }
        $n = 0;
        $rows = $this->sql->all("SELECT DISTINCT dep.client_id, dep.id FROM security_config_deployment dep JOIN security_config_deployment_device d ON d.client_id = dep.client_id AND d.deployment_id = dep.id
            WHERE dep.state = 'queued' AND d.state = 'queued' ORDER BY dep.id LIMIT " . max(1, min(1000, $limit)));
        foreach ($rows as $r) {
            $n += $this->dispatchDeployment((int) $r['client_id'], (int) $r['id'])['queued'];
        }

        return $n;
    }

    /** @return 'queued'|'failed'|'deferred'|'pending' */
    private function dispatchDevice(int $clientId, int $deploymentId, int $deviceId, ?ConfigRevision $rev, ?int $by): string
    {
        // Only a cancel or a revision that cannot be sent is a permanent reason; everything else (a switch, the device row) is tried again.
        if ($rev === null || !$rev->intact()) {
            return $this->failDevice($clientId, $deploymentId, $deviceId, 'The revision is missing or does not match its hash.');
        }
        if (!isset(ConfigAgentJobs::FILES[$rev->provider])) {
            return $this->failDevice($clientId, $deploymentId, $deviceId, 'The agent cannot configure ' . $rev->provider . '.');
        }
        $config = $rev->format === ConfigFormat::Json ? json_decode($rev->body, true) : null;
        if (!is_array($config)) {
            return $this->failDevice($clientId, $deploymentId, $deviceId, 'The revision is not a JSON object.');
        }
        $dev = ($this->deviceLookup)($deviceId);
        if ($dev === null || (int) $dev['client_id'] !== $clientId) {
            // a device that moved to another department is not sent anything by this department's deployment (its new department deploys on its own)
            return $this->failDevice($clientId, $deploymentId, $deviceId, $dev === null ? 'The device is gone.' : 'The device is no longer in this department. Nothing was sent.');
        }
        $os = (string) ($dev['os'] ?? '');
        if (!in_array($os, ConfigAgentJobs::OSES, true)) {
            return $this->failDevice($clientId, $deploymentId, $deviceId, 'The device is not a Windows or Linux device.');
        }
        // The layer was checked when the deployment was made; the device may have moved since (another site or group, another OS). Checked again, right before sending.
        try {
            $unreached = $this->deployments->unreachedDevices($rev, $clientId, [$deviceId]);
        } catch (\LogicException $e) {
            return $this->failDevice($clientId, $deploymentId, $deviceId, mb_substr($e->getMessage(), 0, 200));
        }
        if ($unreached !== []) {
            return $this->failDevice($clientId, $deploymentId, $deviceId, 'The device is no longer reached by the ' . $rev->layer . ' layer of this revision. Nothing was sent.');
        }
        // A company-wide revision is not sent over a more specific profile (department, site, group, OS or device) the device runs or is about to run: that one wins,
        // and a deployment of it may have been started after the rollout was made.
        $more = $this->deployments->overriddenLayer($rev, $deviceId);
        if ($more !== null) {
            return $this->failDevice($clientId, $deploymentId, $deviceId, 'A more specific ' . $more . ' profile applies to this device. Nothing was sent.');
        }
        // Only the files that render at least one setting on this OS: a file without any would be sent as a header alone, which the agent refuses after the other
        // file was already replaced.
        $files = ConfigAgentJobs::managedFiles($rev->provider, $config, $os);
        if ($files === []) {
            return $this->failDevice($clientId, $deploymentId, $deviceId, 'The revision has no settings to deploy to this device.');
        }
        // The new file replaces the old one whole. The daemon's privilege drop (`User clamav`) is not ours to write and not ours to read: the agent must carry it over,
        // and an agent that did not announce that is sent nothing for Linux, because it would leave the daemon running as root.
        $keep = $os === 'linux';
        $caps = $this->deviceCapabilities === null ? null : ($this->deviceCapabilities)($deviceId);
        // an agent without the apply job at all is answered by the job service ("does not support"); every other one must have announced it keeps the privilege drop
        if ($keep && ($caps === null || (in_array(ConfigAgentJobs::CAP_APPLY, $caps, true) && !in_array(ConfigAgentJobs::CAP_PRESERVE, $caps, true)))) {
            return $this->failDevice($clientId, $deploymentId, $deviceId, 'This agent cannot keep the privilege-dropping setting (User) of the existing file; update the agent. Nothing was sent.');
        }
        try {
            $params = [];
            foreach ($files as $file) {
                $params[$file] = ConfigAgentJobs::clamAvApplyParams($rev->contentHash, $config, $file, $os, $keep);
            }
        } catch (\InvalidArgumentException $e) {
            return $this->failDevice($clientId, $deploymentId, $deviceId, mb_substr($e->getMessage(), 0, 200));
        }
        $refused = null;
        try {
            return (string) TransactionGuard::run($this->sql->database(), function () use ($clientId, $deploymentId, $deviceId, $dev, $params, $by, &$refused): string {
                $row = $this->sql->one('SELECT state FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? AND device_id = ? FOR UPDATE', [$clientId, $deploymentId, $deviceId]);
                if ($row === null || $row['state'] !== DeploymentState::Queued->value) {
                    return 'pending';
                }
                if ((int) $this->sql->val("SELECT COUNT(*) FROM security_config_job WHERE client_id = ? AND kind = 'apply' AND deployment_id = ? AND device_id = ? AND applied_at IS NULL", [$clientId, $deploymentId, $deviceId]) > 0) {
                    return 'pending';
                }
                $batch = JobService::uuid();
                $now = $this->sql->utcNow();
                foreach ($params as $file => $p) {
                    $jobId = JobService::uuid();
                    $this->sql->run('INSERT INTO security_config_job (job_id, batch, client_id, device_id, kind, deployment_id, profile_id, file, requested_by, created_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)',
                        [$jobId, $batch, $clientId, $deviceId, 'apply', $deploymentId, $file, $by, $now]);
                    $r = $this->jobs->create($dev, ConfigAgentJobs::JOB_APPLY, null, $p, null, true, $by ?? 0, ['job_id' => $jobId]);
                    if (!$r['ok']) {
                        $refused = [(string) ($r['error'] ?? 'The job could not be queued.'), (string) ($r['code'] ?? 'invalid')];
                        throw new \RuntimeException('refused');   // rolls back the ledger rows and the jobs of the earlier files
                    }
                }
                $this->audit->record(ConfigAudit::DEVICE_STATE_CHANGED, $by, 'security_config_deployment', $deploymentId, 'Configuration jobs queued.', ['client_id' => $clientId, 'device' => $deviceId, 'files' => array_keys($params)]);

                return 'queued';
            }, $this->audit->service());
        } catch (\RuntimeException $e) {
            if ($refused === null) {
                throw $e;
            }
            // The job service said no. A switch that is off may be on again: leave the device queued. Anything else (the agent does not support the job) is the device's failure.
            return in_array($refused[1], ['feature_disabled', 'suspended'], true) ? 'deferred' : $this->failDevice($clientId, $deploymentId, $deviceId, mb_substr($refused[0], 0, 200));
        }
    }

    private function failDevice(int $clientId, int $deploymentId, int $deviceId, string $why): string
    {
        $state = DeploymentState::tryFrom((string) ($this->sql->one('SELECT state FROM security_config_deployment_device WHERE client_id = ? AND deployment_id = ? AND device_id = ?', [$clientId, $deploymentId, $deviceId])['state'] ?? ''));
        if ($state === DeploymentState::Queued) {
            $this->deployments->advance($clientId, $deploymentId, $deviceId, DeploymentState::Downloading);
            $this->deployments->advance($clientId, $deploymentId, $deviceId, DeploymentState::Failed, $why);
        }

        return 'failed';
    }

    /**
     * Cancels the apply jobs of a canceled deployment that no agent has fetched yet (a batch with a job already running is left to finish and report).
     *
     * @return int jobs cancelled
     */
    public function cancelQueued(int $clientId, int $deploymentId, int $byUserId): int
    {
        $n = 0;
        $batches = $this->sql->all("SELECT DISTINCT batch, device_id FROM security_config_job WHERE client_id = ? AND kind = 'apply' AND deployment_id = ? AND applied_at IS NULL", [$clientId, $deploymentId]);
        foreach ($batches as $b) {
            $rows = $this->sql->all('SELECT j.job_id, e.state FROM security_config_job j JOIN endpoint_agent_jobs e ON e.job_id = j.job_id WHERE j.client_id = ? AND j.batch = ?', [$clientId, (string) $b['batch']]);
            if ($rows === [] || array_filter($rows, static fn (array $r): bool => $r['state'] !== 'queued') !== []) {
                continue;
            }
            foreach ($rows as $r) {
                if ($this->jobs->cancel((string) $r['job_id'], (int) $b['device_id'], $byUserId)) {
                    ++$n;
                }
            }
            $now = $this->sql->utcNow();
            $this->sql->run('UPDATE security_config_job SET finished_at = ?, applied_at = ? WHERE client_id = ? AND batch = ? AND applied_at IS NULL', [$now, $now, $clientId, (string) $b['batch']]);
        }

        return $n;
    }

    // ------------------------------------------------------------------ drift

    /**
     * Queues one `sec_config_hash` job per managed file for each device with a verified baseline (`security_config_applied`), optionally one device only. A device
     * that already has a recent unfinished check is skipped.
     *
     * @return array{queued:int,skipped:int} devices given a check, devices left alone
     */
    public function checkDrift(int $clientId, ?int $deviceId = null, int $limit = 200): array
    {
        $out = ['queued' => 0, 'skipped' => 0];
        if (!$this->gate->isOn()) {
            return $out;
        }
        $sql = 'SELECT device_id, profile_id, revision_id FROM security_config_applied WHERE client_id = ?';
        $p = [$clientId];
        if ($deviceId !== null) {
            $sql .= ' AND device_id = ?';
            $p[] = $deviceId;
        }
        foreach ($this->sql->all($sql . ' ORDER BY device_id, profile_id LIMIT ' . max(1, min(1000, $limit)), $p) as $a) {
            try {
                $r = $this->queueHash($clientId, (int) $a['device_id'], (int) $a['profile_id'], (int) $a['revision_id']);
            } catch (\Throwable $e) {
                $r = false;
                error_log('security config drift check: ' . get_class($e));
            }
            ++$out[$r ? 'queued' : 'skipped'];
        }

        return $out;
    }

    /** Every client with a baseline gets a check (the scheduler's call). @return int devices given a check */
    public function checkAllDrift(int $clientLimit = 200): int
    {
        if (!$this->gate->isOn()) {
            return 0;
        }
        $n = 0;
        foreach ($this->sql->all('SELECT DISTINCT client_id FROM security_config_applied ORDER BY client_id LIMIT ' . max(1, min(1000, $clientLimit))) as $c) {
            $n += $this->checkDrift((int) $c['client_id'])['queued'];
        }

        return $n;
    }

    private function queueHash(int $clientId, int $deviceId, int $profileId, int $revisionId): bool
    {
        $rev = $this->profiles->revision($clientId, $revisionId, true);
        if ($rev !== null && $rev->clientId === 0 && !$this->deployments->companyEnabled()) {
            return false;   // the host switched company-wide configuration off: no check is queued for a company baseline (a drift nobody could resolve)
        }
        $config = $rev !== null && $rev->format === ConfigFormat::Json ? json_decode($rev->body, true) : null;
        $dev = ($this->deviceLookup)($deviceId);
        $os = $dev === null ? '' : (string) ($dev['os'] ?? '');
        $files = $rev === null || !is_array($config) || !in_array($os, ConfigAgentJobs::OSES, true) ? [] : ConfigAgentJobs::managedFiles($rev->provider, $config, $os);   // the files the revision manages on this OS, as deployed
        $files = $files === [] ? null : $files;
        if ($rev === null || $files === null || $dev === null || (int) $dev['client_id'] !== $clientId || !in_array($os, ConfigAgentJobs::OSES, true)) {
            return false;
        }
        $refused = false;
        try {
            return (bool) TransactionGuard::run($this->sql->database(), function () use ($clientId, $deviceId, $profileId, $files, $os, $dev, $rev, &$refused): bool {
                // The row of the baseline is the lock: two passes never queue the same check twice.
                if ($this->sql->one('SELECT device_id FROM security_config_applied WHERE client_id = ? AND device_id = ? AND profile_id = ? FOR UPDATE', [$clientId, $deviceId, $profileId]) === null) {
                    return false;
                }
                if ((int) $this->sql->val("SELECT COUNT(*) FROM security_config_job WHERE client_id = ? AND kind = 'hash' AND device_id = ? AND profile_id = ? AND applied_at IS NULL AND created_at > ?", [$clientId, $deviceId, $profileId, $this->sql->utcAt(-self::STALE_HASH_S)]) > 0) {
                    return false;
                }
                $batch = JobService::uuid();
                $now = $this->sql->utcNow();
                foreach ($files as $file) {
                    $jobId = JobService::uuid();
                    $this->sql->run('INSERT INTO security_config_job (job_id, batch, client_id, device_id, kind, deployment_id, profile_id, file, requested_by, created_at) VALUES (?, ?, ?, ?, ?, 0, ?, ?, NULL, ?)',
                        [$jobId, $batch, $clientId, $deviceId, 'hash', $profileId, $file, $now]);
                    $r = $this->jobs->create($dev, ConfigAgentJobs::JOB_HASH, null, ConfigAgentJobs::hashParams($rev->provider, $file, $os), null, false, 0, ['job_id' => $jobId]);
                    if (!$r['ok']) {
                        $refused = true;
                        throw new \RuntimeException('refused');
                    }
                }

                return true;
            }, $this->audit->service());
        } catch (\RuntimeException $e) {
            if ($refused) {
                return false;   // the job service said no (switch, unsupported agent): the next pass tries again
            }
            throw $e;
        }
    }

    // ------------------------------------------------------------------ reports

    /**
     * A job reached a final state (the listener of {@see \RivetCore\Rmm\RmmModule::jobs()}). Applies the batch when it was the last one. True when this call applied it.
     *
     * @param array<string,mixed> $dev
     */
    public function onJobFinished(array $dev, string $jobId, string $type, string $state): bool
    {
        if (!$this->gate->isOn() || !ConfigAgentJobs::isConfigJob($type) || !in_array($state, self::FINAL, true)) {
            return false;
        }
        // The ledger row decides the client (a device moved to another client meanwhile still answers the deployment of the client that sent the job); the device must be the one the job was queued for.
        $row = $this->sql->one('SELECT batch, client_id FROM security_config_job WHERE job_id = ? AND device_id = ?', [$jobId, (int) $dev['device_id']]);
        if ($row === null) {
            return false;
        }
        $this->sql->run('UPDATE security_config_job SET finished_at = COALESCE(finished_at, ?) WHERE job_id = ? AND client_id = ?', [$this->sql->utcNow(), $jobId, (int) $row['client_id']]);

        return $this->completeBatch((int) $row['client_id'], (string) $row['batch']);
    }

    /**
     * Applies the batches whose jobs all finished but were not applied (a listener that failed, a report that arrived late). Run by the scheduler.
     *
     * @return int batches applied
     */
    public function sweep(int $limit = 200): int
    {
        if (!$this->gate->isOn()) {
            return 0;
        }
        $now = $this->sql->utcNow();
        $this->sql->run("UPDATE security_config_job c JOIN endpoint_agent_jobs e ON e.job_id = c.job_id SET c.finished_at = ? WHERE c.finished_at IS NULL AND c.applied_at IS NULL AND e.state IN ('succeeded','failed','timed_out','cancelled','expired','refused')", [$now]);
        $n = 0;
        foreach ($this->sql->all('SELECT client_id, batch FROM security_config_job WHERE applied_at IS NULL AND finished_at IS NOT NULL GROUP BY client_id, batch ORDER BY MIN(created_at) LIMIT ' . max(1, min(1000, $limit))) as $b) {
            $n += $this->completeBatch((int) $b['client_id'], (string) $b['batch']) ? 1 : 0;
        }

        return $n;
    }

    private function completeBatch(int $clientId, string $batch): bool
    {
        $rows = $this->sql->all('SELECT * FROM security_config_job WHERE client_id = ? AND batch = ? ORDER BY file', [$clientId, $batch]);
        foreach ($rows as $r) {
            if ($r['finished_at'] === null || $r['applied_at'] !== null) {
                return false;
            }
        }
        if ($rows === [] || $this->sql->run('UPDATE security_config_job SET applied_at = ? WHERE client_id = ? AND batch = ? AND applied_at IS NULL', [$claimed = $this->sql->utcNow(), $clientId, $batch]) !== count($rows)) {
            return false;   // somebody else applied it
        }
        $first = $rows[0];
        $deviceId = (int) $first['device_id'];
        $finals = [];
        foreach ($this->sql->all('SELECT job_id, state, output FROM endpoint_agent_jobs WHERE device_id = ? AND job_id IN (' . implode(',', array_fill(0, count($rows), '?')) . ')', [$deviceId, ...array_map(static fn (array $r): string => (string) $r['job_id'], $rows)]) as $j) {
            $finals[(string) $j['job_id']] = $j;
        }
        try {
            if ($first['kind'] === 'apply') {
                $outputs = [];
                foreach ($rows as $r) {
                    $j = $finals[(string) $r['job_id']] ?? null;
                    $outputs[] = $this->applyOutput((string) $r['file'], $j === null ? 'missing' : (string) $j['state'], $j === null ? '' : (string) ($j['output'] ?? ''));
                }
                $this->deployments->recordAgentReports($clientId, (int) $first['deployment_id'], $deviceId, $outputs);
            } else {
                $outputs = [];
                foreach ($rows as $r) {
                    $j = $finals[(string) $r['job_id']] ?? null;
                    if ($j === null || $j['state'] !== 'succeeded') {
                        return true;   // the device did not answer: that is not drift
                    }
                    $outputs[] = (string) ($j['output'] ?? '');
                }
                $this->drift->reportAgentFiles($clientId, $deviceId, (int) $first['profile_id'], $outputs);
            }
        } catch (\Throwable $e) {
            error_log('security config report: ' . get_class($e));
            if ($e->getCode() === 1205 || TransactionGuard::ended($e, $this->sql->database())) {
                // the database ended the work, not a rule: give the batch back, so the next pass of sweep() records the report (what was already recorded is passed over)
                $this->sql->run('UPDATE security_config_job SET applied_at = NULL WHERE client_id = ? AND batch = ? AND applied_at = ?', [$clientId, $batch, $claimed]);

                return false;
            }
            // e.g. the deployment was canceled meanwhile: the batch stays applied
        }

        return true;
    }

    /** The report of an apply job: the agent's own when it parses (a failed job usually carries one), otherwise a failure naming what happened. */
    private function applyOutput(string $file, string $state, string $output): string
    {
        if ($output !== '') {
            try {
                ConfigAgentJobs::parseReport($output);

                return $state === 'succeeded' ? $output : $this->failed($output, $state);
            } catch (\InvalidArgumentException) {
                // not a report of the contract: fall through
            }
        }

        return (string) json_encode(['v' => 1, 'ok' => false, 'file' => $file, 'states' => ['failed'], 'detail' => $state === 'succeeded' ? 'The agent sent no readable report.' : 'The job ended as ' . $state . '.']);
    }

    /** A report that came with a job that did not succeed is never taken as a success, whatever it says. */
    private function failed(string $output, string $state): string
    {
        $d = json_decode($output, true);
        $d = is_array($d) ? $d : [];
        $d['ok'] = false;
        $d['states'] = array_values(array_unique([...(is_array($d['states'] ?? null) ? $d['states'] : []), 'failed']));
        if (!is_string($d['detail'] ?? null) || $d['detail'] === '') {
            $d['detail'] = 'The job ended as ' . $state . '.';
        }

        return (string) json_encode($d);
    }
}
