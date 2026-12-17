<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv;

use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Rmm\Job\JobService;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\FindingStatus;
use RivetCore\Security\HealthStatus;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityAccess;
use RivetCore\Security\SecurityAudit;
use RivetCore\Security\SecurityDeviceState;
use RivetCore\Security\SecurityDeviceStateStore;
use RivetCore\Security\SecurityFinding;
use RivetCore\Security\SecurityFindingStore;
use RivetCore\Security\Severity;

/**
 * Queues the ClamAV jobs (status, scan, quarantine, restore, delete) as signed Rmm jobs and applies what the agent reports: device state (version, signature age,
 * service health), findings and quarantine records. A request needs the `clamav` switch (with `security_config` and `security_providers`) and the ability
 * (`security.view` for a status read, `security.manage` for the rest). A report is applied once per job (ledger table `clamav_job`) and is applied whatever the
 * switch says: a result that arrives is never lost.
 *
 * The scan never changes a file. Quarantine, restore and delete are separate, audited requests; nothing is moved automatically.
 *
 * @api
 */
final class ClamAvService
{
    private readonly SecurityAccess $access;

    public function __construct(
        private readonly Sql $sql,
        private readonly JobService $jobs,
        private readonly RmmSettings $settings,
        private readonly SecurityFindingStore $findings,
        private readonly SecurityDeviceStateStore $states,
        private readonly QuarantineStore $quarantine,
        private readonly SecurityAudit $audit = new SecurityAudit(),
        ?AccessPolicyInterface $policy = null,
    ) {
        $this->access = new SecurityAccess($policy);
    }

    public const OFF = 'The ClamAV integration is switched off on this server.';

    // ------------------------------------------------------------------ requests

    /**
     * @param array<string,mixed> $dev the device row
     * @return array{ok:bool,job_id?:string,skipped?:string,error?:string,code?:string}
     */
    public function requestStatus(array $dev, ?int $actorUserId, string $source = 'manual'): array
    {
        $this->access->require($actorUserId, SecurityAbility::VIEW, (int) $dev['client_id']);

        return $this->queue($dev, ClamAvProtocol::JOB_STATUS, [], $actorUserId, $source);
    }

    /**
     * @param array<string,mixed> $dev
     * @return array{ok:bool,job_id?:string,skipped?:string,error?:string,code?:string}
     */
    public function requestScan(array $dev, ScanRequest $scan, ?int $actorUserId, string $source = 'manual'): array
    {
        $this->access->require($actorUserId, SecurityAbility::MANAGE, (int) $dev['client_id']);

        return $this->queue($dev, ClamAvProtocol::JOB_SCAN, $scan->toParams(), $actorUserId, $source);
    }

    /**
     * The scan of a schedule: the system acts, no person is asked (the schedule was created by someone with `security.manage`).
     *
     * @param array<string,mixed> $dev
     * @return array{ok:bool,job_id?:string,skipped?:string,error?:string,code?:string}
     */
    public function requestScheduledScan(array $dev, ScanRequest $scan): array
    {
        return $this->queue($dev, ClamAvProtocol::JOB_SCAN, $scan->toParams(), null, 'schedule');
    }

    /**
     * Move one file to the agent's quarantine. `$findingId` ties it to the finding it answers (that finding is resolved when the file is held).
     *
     * @param array<string,mixed> $dev
     * @return array{ok:bool,job_id?:string,skipped?:string,error?:string,code?:string}
     */
    public function requestQuarantine(array $dev, ?int $actorUserId, string $path, string $threat = '', ?int $findingId = null): array
    {
        $client = (int) $dev['client_id'];
        $this->access->require($actorUserId, SecurityAbility::MANAGE, $client);
        $params = ['action' => 'quarantine', 'path' => $path];
        if ($threat !== '') {
            $params['threat'] = mb_substr($threat, 0, 120);
        }
        if ($findingId !== null) {
            $f = $this->findings->get(null, $client, $findingId);
            if ($f === null || $f->provider !== ClamAvProtocol::PROVIDER || $f->deviceId !== (int) $dev['device_id']) {
                return ['ok' => false, 'error' => 'That finding is not a ClamAV finding of this device.', 'code' => 'invalid'];
            }
        }

        return $this->queue($dev, ClamAvProtocol::JOB_QUARANTINE, $params, $actorUserId, 'manual', 'quarantine', $findingId);
    }

    /**
     * Put a quarantined file back where it came from (the agent refuses to overwrite). `$asFalsePositive` records the decision that the scanner was wrong.
     *
     * @param array<string,mixed> $dev
     * @return array{ok:bool,job_id?:string,skipped?:string,error?:string,code?:string}
     */
    public function requestRestore(array $dev, ?int $actorUserId, int $recordId, bool $asFalsePositive = false): array
    {
        return $this->requestOnItem($dev, $actorUserId, $recordId, 'restore', $asFalsePositive ? 'false_positive' : 'restore');
    }

    /**
     * @param array<string,mixed> $dev
     * @return array{ok:bool,job_id?:string,skipped?:string,error?:string,code?:string}
     */
    public function requestDelete(array $dev, ?int $actorUserId, int $recordId): array
    {
        return $this->requestOnItem($dev, $actorUserId, $recordId, 'delete', 'delete');
    }

    /**
     * @param array<string,mixed> $dev
     * @return array{ok:bool,job_id?:string,skipped?:string,error?:string,code?:string}
     */
    private function requestOnItem(array $dev, ?int $actorUserId, int $recordId, string $action, string $intent): array
    {
        $client = (int) $dev['client_id'];
        $this->access->require($actorUserId, SecurityAbility::MANAGE, $client);
        $rec = $this->quarantine->get(null, $client, $recordId);
        if ($rec === null || $rec->deviceId !== (int) $dev['device_id'] || $rec->status !== QuarantineStatus::Quarantined) {
            return ['ok' => false, 'error' => 'That item is not held in this device\'s quarantine.', 'code' => 'invalid'];
        }

        return $this->queue($dev, ClamAvProtocol::JOB_QUARANTINE, ['action' => $action, 'id' => $rec->itemId], $actorUserId, 'manual', $intent, $recordId);
    }

    /**
     * @param array<string,mixed> $dev
     * @param array<string,mixed> $params
     * @return array{ok:bool,job_id?:string,skipped?:string,error?:string,code?:string}
     */
    private function queue(array $dev, string $type, array $params, ?int $userId, string $source, string $intent = '', ?int $refId = null): array
    {
        if (!$this->settings->featureOn(ClamAvProtocol::FEATURE)) {
            return ['ok' => false, 'error' => self::OFF, 'code' => 'feature_disabled'];
        }
        $deviceId = (int) $dev['device_id'];
        $client = (int) $dev['client_id'];
        if ($type !== ClamAvProtocol::JOB_QUARANTINE) {
            $pending = $this->pendingJob($deviceId, $type);
            if ($pending !== null) {
                return ['ok' => true, 'skipped' => 'already_queued', 'job_id' => $pending];
            }
        }
        $jobId = JobService::uuid();
        // The ledger row first: a result can never arrive for a job the ledger does not know.
        $this->sql->run('INSERT INTO clamav_job (job_id, client_id, device_id, type, source, intent, ref_id, requested_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [$jobId, $client, $deviceId, $type, $source, $intent, $refId, $userId, $this->sql->utcNow()]);
        $r = $this->jobs->create($dev, $type, null, $params, null, false, $userId ?? 0, ['job_id' => $jobId]);
        if (!$r['ok']) {
            $this->sql->run('DELETE FROM clamav_job WHERE job_id = ?', [$jobId]);

            return ['ok' => false, 'error' => (string) ($r['error'] ?? 'The job could not be queued.'), 'code' => (string) ($r['code'] ?? 'invalid')];
        }
        $this->audit->record('clamav.' . ($intent !== '' ? $intent : substr($type, 7)) . '.requested', $userId, 'endpoint_agent_device', $deviceId, 'ClamAV job queued', ['client_id' => $client, 'device_id' => $deviceId, 'job_id' => $jobId, 'type' => $type]);

        return ['ok' => true, 'job_id' => $jobId];
    }

    /**
     * Cancels a scan of this device that has not started (the job service cancels queued jobs; a scan the agent is already running finishes and reports). Only a
     * `clamav_scan` of the ledger is cancelled, a quarantine job never. Needs `security.manage`.
     *
     * @param array<string,mixed> $dev
     * @return array{ok:bool,error?:string,code?:string}
     */
    public function cancelScan(array $dev, ?int $actorUserId, string $jobId): array
    {
        $client = (int) $dev['client_id'];
        $this->access->require($actorUserId, SecurityAbility::MANAGE, $client);
        if (!$this->settings->featureOn(ClamAvProtocol::FEATURE)) {
            return ['ok' => false, 'error' => self::OFF, 'code' => 'feature_disabled'];
        }
        $led = $this->sql->one('SELECT job_id FROM clamav_job WHERE job_id = ? AND client_id = ? AND device_id = ? AND type = ? AND applied_at IS NULL', [$jobId, $client, (int) $dev['device_id'], ClamAvProtocol::JOB_SCAN]);
        if ($led === null) {
            return ['ok' => false, 'error' => 'That is not a pending scan of this device.', 'code' => 'invalid'];
        }
        if (!$this->jobs->cancel($jobId, (int) $dev['device_id'], (int) ($actorUserId ?? 0))) {
            return ['ok' => false, 'error' => 'The scan has already started or finished and cannot be cancelled.', 'code' => 'not_cancellable'];
        }
        $this->audit->record('clamav.scan.cancelled', $actorUserId, 'endpoint_agent_device', (int) $dev['device_id'], 'ClamAV scan cancelled', ['client_id' => $client, 'device_id' => (int) $dev['device_id'], 'job_id' => $jobId]);

        return ['ok' => true];
    }

    /** The id of a status or scan job of this device that is still queued or running (and not older than a day). */
    public function pendingJob(int $deviceId, string $type): ?string
    {
        $r = $this->sql->one("SELECT c.job_id FROM clamav_job c JOIN endpoint_agent_jobs j ON j.job_id = c.job_id
            WHERE c.device_id = ? AND c.type = ? AND j.state IN ('queued','running') AND c.created_at > ? ORDER BY c.created_at DESC LIMIT 1", [$deviceId, $type, $this->sql->utcAt(-86400)]);

        return $r === null ? null : (string) $r['job_id'];
    }

    // ------------------------------------------------------------------ reports

    /**
     * Apply one finished job (the `endpoint_agent_jobs` row). True when this call applied it; false when it was applied before or is not ours.
     *
     * @param array<string,mixed> $dev
     * @param array<string,mixed> $job
     */
    public function applyJob(array $dev, array $job): bool
    {
        $led = $this->sql->one('SELECT * FROM clamav_job WHERE job_id = ? AND device_id = ?', [(string) $job['job_id'], (int) $dev['device_id']]);
        if ($led === null || $led['applied_at'] !== null) {
            return false;
        }
        if ($this->sql->run('UPDATE clamav_job SET applied_at = ? WHERE job_id = ? AND applied_at IS NULL', [$this->sql->utcNow(), (string) $job['job_id']]) !== 1) {
            return false;
        }
        $failed = (string) $job['state'] !== 'succeeded';
        $out = (string) ($job['output'] ?? '');
        switch ((string) $led['type']) {
            case ClamAvProtocol::JOB_STATUS:
                if (!$failed) {
                    $this->applyStatus($dev, $out);
                }
                break;
            case ClamAvProtocol::JOB_SCAN:
                $this->applyScan($dev, $led, $failed ? null : $out, (string) $job['state']);
                break;
            case ClamAvProtocol::JOB_QUARANTINE:
                if (!$failed) {
                    $this->applyQuarantine($dev, $led, $out);
                }
                break;
        }

        return true;
    }

    /**
     * Apply finished jobs not applied yet (a listener that failed, a late result). A job lost without a result is given an hour to arrive.
     *
     * @param callable(int):?array<string,mixed> $deviceLookup device id => device row
     */
    public function applyPending(int $limit, callable $deviceLookup): int
    {
        $rows = $this->sql->all("SELECT j.* FROM clamav_job c JOIN endpoint_agent_jobs j ON j.job_id = c.job_id
            WHERE c.applied_at IS NULL AND j.state IN ('succeeded','failed','timed_out','cancelled','expired','refused')
              AND NOT (COALESCE(j.reason, '') IN ('result_lost','no_result_by_deadline','never_started') AND j.finished_at > ?) ORDER BY c.created_at LIMIT " . max(1, min(500, $limit)), [$this->sql->utcAt(-3600)]);
        $n = 0;
        foreach ($rows as $j) {
            $dev = $deviceLookup((int) $j['device_id']);
            if ($dev === null) {
                $this->sql->run('UPDATE clamav_job SET applied_at = ? WHERE job_id = ?', [$this->sql->utcNow(), $j['job_id']]);
                continue;
            }
            $n += $this->applyJob($dev, $j) ? 1 : 0;
        }

        return $n;
    }

    /** @param array<string,mixed> $dev */
    private function applyStatus(array $dev, string $out): void
    {
        $r = json_decode($out, true);
        if (!is_array($r) || ($r['ok'] ?? false) !== true) {
            return;
        }
        $installed = ($r['installed'] ?? false) === true;
        $version = $installed && is_string($r['version'] ?? null) && preg_match('/^[0-9][0-9A-Za-z.+_-]{0,31}$/D', $r['version']) === 1 ? $r['version'] : null;
        $health = $installed ? (HealthStatus::tryFrom(is_string($r['service_health'] ?? null) ? $r['service_health'] : '') ?? HealthStatus::Unknown) : HealthStatus::Unknown;
        $sigAt = null;
        if ($installed && is_string($r['signatures_at'] ?? null)) {
            try {
                $sigAt = new \DateTimeImmutable($r['signatures_at']);
            } catch (\Exception) {
                $sigAt = null;
            }
        }
        $this->states->record(new SecurityDeviceState(ClamAvProtocol::PROVIDER, (int) $dev['client_id'], (int) $dev['device_id'], $version, $health, $sigAt, null, new \DateTimeImmutable('@' . $this->sql->time())));
    }

    /**
     * @param array<string,mixed> $dev
     * @param array<string,mixed> $led
     */
    private function applyScan(array $dev, array $led, ?string $out, string $state): void
    {
        $result = $out === null ? ($state === 'cancelled' ? 'cancelled' : 'error') : null;
        $scanned = $infected = null;
        $ended = $this->sql->utcNow();
        if ($out !== null) {
            $r = ScanResult::fromReport($out);
            if (is_string($r)) {
                $result = $r === 'cancelled' ? 'cancelled' : 'error';
            } else {
                $result = $r->state();
                $scanned = $r->scannedFiles;
                $infected = $r->infectedFiles;
                $ended = ($r->endedAt ?? new \DateTimeImmutable('@' . $this->sql->time()))->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s');
                $client = (int) $dev['client_id'];
                $device = (int) $dev['device_id'];
                $seen = $r->endedAt ?? new \DateTimeImmutable('@' . $this->sql->time());
                foreach ($r->findings as $f) {
                    $this->findings->record(new SecurityFinding(ClamAvProtocol::PROVIDER, $client, $device, Severity::High, 'malware', mb_substr($f['threat'] . ' in ' . $f['path'], 0, 300), '', $seen, $seen, 'ca:' . sha1($device . '|' . $f['path'] . '|' . $f['threat'])));
                }
            }
        }
        $this->sql->run('UPDATE clamav_job SET result = ?, scanned_files = ?, infected_files = ?, ended_at = ? WHERE job_id = ?', [$result, $scanned, $infected, $ended, (string) $led['job_id']]);
    }

    /**
     * @param array<string,mixed> $dev
     * @param array<string,mixed> $led
     */
    private function applyQuarantine(array $dev, array $led, string $out): void
    {
        $r = json_decode($out, true);
        if (!is_array($r) || ($r['ok'] ?? false) !== true || !is_string($r['action'] ?? null)) {
            return;
        }
        $client = (int) $dev['client_id'];
        $device = (int) $dev['device_id'];
        $by = $led['requested_by'] === null ? null : (int) $led['requested_by'];
        $item = is_array($r['item'] ?? null) ? $r['item'] : [];
        $id = is_string($item['id'] ?? null) && preg_match(ClamAvProtocol::ITEM_ID_RE, $item['id']) === 1 ? $item['id'] : null;
        if ($r['action'] === 'quarantine' && $id !== null) {
            $findingId = $led['ref_id'] === null ? null : (int) $led['ref_id'];
            $recId = $this->quarantine->record($client, $device, $id, is_string($item['original_path'] ?? null) ? $item['original_path'] : '', is_string($item['sha256'] ?? null) ? $item['sha256'] : '', is_int($item['size'] ?? null) ? $item['size'] : 0, is_string($item['threat'] ?? null) ? $item['threat'] : '', $findingId, $by);
            $this->audit->record('clamav.quarantine.quarantined', $by, 'clamav_quarantine', $recId, 'ClamAV quarantined a file', ['client_id' => $client, 'device_id' => $device]);
            if ($findingId !== null && $by !== null) {
                $this->findings->setStatus($by, $client, $findingId, FindingStatus::Resolved);
            }

            return;
        }
        $recId = $led['ref_id'] === null ? 0 : (int) $led['ref_id'];
        if ($recId <= 0) {
            return;
        }
        $to = match ((string) $led['intent'] . '|' . $r['action']) {
            'false_positive|restore' => QuarantineStatus::FalsePositive,
            'restore|restore' => QuarantineStatus::Restored,
            'delete|delete' => QuarantineStatus::Deleted,
            default => null,
        };
        if ($to !== null) {
            $this->quarantine->setStatus($by, $client, $recId, $to, false);
        }
    }
}
