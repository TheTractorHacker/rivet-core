<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv;

use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Rmm\Contracts\RmmBridgeInterface;
use RivetCore\Rmm\Crypto\Redactor;
use RivetCore\Rmm\Job\JobService;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\RmmEventPublisher;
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
 * switch says: a result that arrives is never lost (a job that failed is recorded as a failure, see below).
 *
 * The scan never changes a file. Quarantine, restore and delete are separate, audited requests; nothing is moved automatically.
 *
 * A result is never read as better than it is. A scan finding the agent flags `unverified` is stored as a finding marked "Unverified detection" (external id
 * `cu:`), never dropped and never offered for quarantine; when the count of infected files is above the list, or the scan is flagged `findings_ambiguous`, one
 * finding per device records that detections could not be listed (external id `cl:`, see {@see FindingOutcome::markOf()}). A quarantine, restore or delete job
 * that did not go through is recorded on the finding ({@see FindingDetailStore}, {@see FindingOutcome}), in the audit log (`clamav.<quarantine|restore|delete>.failed`)
 * and as an alert (see {@see ClamAvActionAlerts}: a `security_alert_state` row and the edition's bridge alert, then `rmm.security.alert_opened` with the real alert id;
 * one alert per finding, held item or file, closed when a later request succeeds or the finding is resolved); the finding stays as it was (open). A quarantine that
 * left other hard links is recorded the same way and the finding is not resolved. The alert needs the optional last arguments `$events` and `$bridge` (the module
 * passes both); without a bridge no alert is opened (the rest is recorded all the same).
 *
 * @api
 */
final class ClamAvService
{
    /** `clamav_job.result` of a scan applied without a report: the real report is applied when it arrives. */
    private const NO_REPORT = 'no_report';
    /** An apply that threw, or was taken back as stale, is tried again until this many attempts failed. */
    public const MAX_APPLY_ATTEMPTS = 6;
    /** Seconds to wait after the 1st, 2nd, ... failed attempt: 1, 5, 15, 60 minutes, then 6 hours. */
    public const APPLY_DELAYS = [60, 300, 900, 3600, 21600];
    /** Kind of the finding that says a scan result could not be saved. */
    public const KIND_RESULT_LOST = 'scan_result_lost';
    /** A claim older than this with no end is taken back by the housekeeping pass. */
    public const STALE_APPLY_SECONDS = 900;

    private readonly SecurityAccess $access;
    private readonly FindingDetailStore $details;
    private readonly ?ClamAvActionAlerts $alerts;

    public function __construct(
        private readonly Sql $sql,
        private readonly JobService $jobs,
        private readonly RmmSettings $settings,
        private readonly SecurityFindingStore $findings,
        private readonly SecurityDeviceStateStore $states,
        private readonly QuarantineStore $quarantine,
        private readonly SecurityAudit $audit = new SecurityAudit(),
        ?AccessPolicyInterface $policy = null,
        ?RmmEventPublisher $events = null,
        ?RmmBridgeInterface $bridge = null,
    ) {
        $this->access = new SecurityAccess($policy);
        $this->details = new FindingDetailStore($sql, $policy);
        $this->alerts = $bridge === null ? null : new ClamAvActionAlerts($sql, $settings, $bridge, $events, $this->audit);
    }

    public const HISTORY_MAX = 200;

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
     * The status read of the scheduled status pass ({@see ClamAvScheduler::runStatusDue()}): the system acts, no person is asked. The job service still enforces
     * the `clamav:status` capability the agent announced and refuses revoked or retired devices.
     *
     * @param array<string,mixed> $dev
     * @return array{ok:bool,job_id?:string,skipped?:string,error?:string,code?:string}
     */
    public function requestScheduledStatus(array $dev): array
    {
        return $this->queue($dev, ClamAvProtocol::JOB_STATUS, [], null, 'schedule');
    }

    /**
     * Move one file to the agent's quarantine. `$findingId` ties it to the finding it answers (that finding is resolved when the file is held).
     * `$sha256` is the hash the file had when a scan reported it: it is sent (the agent then moves the file only if it still has that hash) only to a device whose
     * agent announced `clamav:sha256`; for any other device it is left out and the result says `sha256_checked` false. Without `$sha256`, the hash recorded for the
     * finding is used when `$path` is that finding's own path.
     *
     * @param array<string,mixed> $dev
     * @return array{ok:bool,job_id?:string,skipped?:string,error?:string,code?:string,sha256_checked?:bool}
     */
    public function requestQuarantine(array $dev, ?int $actorUserId, string $path, string $threat = '', ?int $findingId = null, ?string $sha256 = null): array
    {
        $client = (int) $dev['client_id'];
        $this->access->require($actorUserId, SecurityAbility::MANAGE, $client);
        if ($sha256 !== null && preg_match(ClamAvProtocol::SHA256_RE, $sha256) !== 1) {
            return ['ok' => false, 'error' => 'The hash must be 64 lower-case hex characters.', 'code' => 'invalid'];
        }
        if (!$this->announced((int) $dev['device_id'], ClamAvProtocol::CAP_VERIFIED)) {
            // never sent to an agent that does not scan a file again before it moves it (the same rule as canQuarantine(), for a request that names no finding too)
            return ['ok' => false, 'error' => FindingOutcome::blockText(FindingOutcome::BLOCK_AGENT_UPDATE), 'code' => 'agent_update_required'];
        }
        $params = ['action' => 'quarantine', 'path' => $path];
        if ($threat !== '') {
            $params['threat'] = mb_substr($threat, 0, 120);
        }
        if ($findingId !== null) {
            $f = $this->findings->get($actorUserId, $client, $findingId);
            if ($f === null || $f->provider !== ClamAvProtocol::PROVIDER || $f->deviceId !== (int) $dev['device_id']) {
                return ['ok' => false, 'error' => 'That finding is not a ClamAV finding of this device.', 'code' => 'invalid'];
            }
            if (($block = $this->canQuarantine($dev, $f)) !== null) {
                return ['ok' => false, 'error' => FindingOutcome::blockText($block), 'code' => $block === FindingOutcome::BLOCK_AGENT_UPDATE ? 'agent_update_required' : 'invalid'];
            }
            if ($sha256 === null && ($this->exactPathOfFinding($client, $f)[0] ?? null) === $path) {
                $sha256 = $this->details->hashOf($client, $findingId);
            }
        }
        $checked = $sha256 !== null && $this->announced((int) $dev['device_id'], ClamAvProtocol::CAP_SHA256);
        if ($checked) {
            $params['sha256'] = $sha256;
        }
        $r = $this->queue($dev, ClamAvProtocol::JOB_QUARANTINE, $params, $actorUserId, 'manual', 'quarantine', $findingId);

        return $r['ok'] ? $r + ['sha256_checked' => $checked] : $r;
    }

    /**
     * Why a quarantine cannot be offered for a finding on a device, as a reason code of {@see FindingOutcome} (`BLOCK_*`; {@see FindingOutcome::blockText()} is the sentence
     * to show), or null when it can. One rule for every caller:
     *  - not a ClamAV finding of this device: `not_clamav_finding`;
     *  - `cl:` (detections that could not be listed, no file): `unlisted`; `cu:` (an entry the agent could not read with certainty): `unverified_entry`; both never;
     *  - a device whose agent did not announce `clamav:verified` (it does not scan a file again before it moves it, so a finding forged by a file name could take another
     *    file away): `agent_update_required`, whatever the mark of the finding. Every ordinary `ca:` finding is allowed on a device that announced it.
     *
     * @param array<string,mixed> $dev the device row
     */
    public function canQuarantine(array $dev, SecurityFinding $f): ?string
    {
        if ($f->provider !== ClamAvProtocol::PROVIDER || $f->deviceId !== (int) $dev['device_id'] || $f->clientId !== (int) $dev['client_id']) {
            return FindingOutcome::BLOCK_NOT_CLAMAV;
        }
        if (str_starts_with($f->externalId, 'cl:') || str_starts_with($f->externalId, 'cs:')) {
            return FindingOutcome::BLOCK_UNLISTED;
        }
        if (str_starts_with($f->externalId, 'cu:')) {
            return FindingOutcome::BLOCK_UNREADABLE_ENTRY;
        }
        if (!$this->announced((int) $dev['device_id'], ClamAvProtocol::CAP_VERIFIED)) {
            return FindingOutcome::BLOCK_AGENT_UPDATE;
        }

        return null;
    }

    /** The mark of a finding ({@see FindingOutcome::markOf()}), with the detail record read: `confirmed` only when the agent proved it. No ability check (the caller has the finding). */
    public function findingMark(SecurityFinding $f): string
    {
        $detail = $f->id === null ? null : $this->details->read($f->clientId, $f->id);

        return FindingOutcome::markOf($f, $detail);
    }

    /** Whether the device's agent announced a capability (read from its stored check-in state; false when nothing is stored). */
    private function announced(int $deviceId, string $capability): bool
    {
        $raw = $this->sql->val('SELECT capabilities_json FROM rmm_device_state WHERE device_id = ?', [$deviceId]);
        $caps = is_string($raw) ? json_decode($raw, true) : null;

        return is_array($caps) && in_array($capability, $caps, true);
    }

    /**
     * Quarantines the file of a ClamAV finding. The path is NEVER a caller's input: it is read back from the finding itself (a ClamAV finding's title is
     * "<threat> in <path>" and its external id is `ca:` plus the SHA-1 of "<device>|<path>|<threat>"; the split is accepted only when that hash matches, so a
     * title that was cut short or edited never yields a path). The path then goes through the job type's own allow-list (absolute and clean). A finding that
     * is another client's, another device's or not ClamAV's is refused; a resolved finding is refused (its file is already handled).
     *
     * @param array<string,mixed> $dev
     * @return array{ok:bool,job_id?:string,skipped?:string,error?:string,code?:string,sha256_checked?:bool}
     */
    public function requestQuarantineOfFinding(array $dev, ?int $actorUserId, int $findingId): array
    {
        $client = (int) $dev['client_id'];
        $this->access->require($actorUserId, SecurityAbility::MANAGE, $client);
        $f = $this->findings->get($actorUserId, $client, $findingId);
        if ($f === null) {
            return ['ok' => false, 'error' => 'No such finding.', 'code' => 'not_found'];
        }
        if ($f->provider !== ClamAvProtocol::PROVIDER || $f->deviceId !== (int) $dev['device_id']) {
            return ['ok' => false, 'error' => 'That finding is not a ClamAV finding of this device.', 'code' => 'invalid'];
        }
        if ($f->status === FindingStatus::Resolved) {
            return ['ok' => false, 'error' => 'That finding is already resolved.', 'code' => 'conflict'];
        }
        if (($block = $this->canQuarantine($dev, $f)) !== null) {
            return ['ok' => false, 'error' => FindingOutcome::blockText($block), 'code' => $block === FindingOutcome::BLOCK_AGENT_UPDATE ? 'agent_update_required' : 'invalid'];
        }
        $found = $this->exactPathOfFinding((int) $dev['client_id'], $f);
        if ($found === null) {
            return ['ok' => false, 'error' => 'The finding does not hold a file path that can be quarantined.', 'code' => 'invalid'];
        }

        return $this->requestQuarantine($dev, $actorUserId, $found[0], $found[1], $findingId);
    }

    /**
     * The stored path and threat of a ClamAV finding, or null when they cannot be proven (see {@see requestQuarantineOfFinding()}).
     *
     * @return array{0:string,1:string}|null [path, threat]
     */
    public static function pathOfFinding(SecurityFinding $f): ?array
    {
        if ($f->provider !== ClamAvProtocol::PROVIDER || $f->deviceId === null) {
            return null;
        }
        $titles = [$f->title];
        if (str_starts_with($f->title, ClamAvProtocol::UNVERIFIED_PREFIX)) {
            $titles[] = substr($f->title, strlen(ClamAvProtocol::UNVERIFIED_PREFIX));   // a finding without the agent's proof: "Unverified detection: <threat> in <path>"
        }
        foreach ($titles as $title) {
            for ($at = strpos($title, ' in '); $at !== false; $at = strpos($title, ' in ', $at + 1)) {
                $threat = substr($title, 0, $at);
                $path = substr($title, $at + 4);
                if ($threat !== '' && ClamAvProtocol::isCleanAbsolutePath($path) && hash_equals($f->externalId, 'ca:' . sha1($f->deviceId . '|' . $path . '|' . $threat))) {
                    return [$path, $threat];
                }
            }
        }

        return null;
    }

    /**
     * {@see pathOfFinding()}, and for a finding whose title shows the path redacted (the title leaves the application in alerts, tickets and webhooks) the exact path
     * kept in its detail row, accepted only when it hashes to the finding's external id.
     *
     * @return array{0:string,1:string}|null [path, threat]
     */
    private function exactPathOfFinding(int $client, SecurityFinding $f): ?array
    {
        $exact = $f->id === null ? '' : $this->details->exactPathOf($client, $f->id);
        if ($exact === '' || $f->provider !== ClamAvProtocol::PROVIDER || $f->deviceId === null || !ClamAvProtocol::isCleanAbsolutePath($exact)) {
            return self::pathOfFinding($f);
        }
        $title = str_starts_with($f->title, ClamAvProtocol::UNVERIFIED_PREFIX) ? substr($f->title, strlen(ClamAvProtocol::UNVERIFIED_PREFIX)) : $f->title;
        for ($at = strpos($title, ' in '); $at !== false; $at = strpos($title, ' in ', $at + 1)) {
            $threat = substr($title, 0, $at);
            if ($threat !== '' && hash_equals($f->externalId, 'ca:' . sha1($f->deviceId . '|' . $exact . '|' . $threat))) {
                return [$exact, $threat];
            }
        }

        return self::pathOfFinding($f);
    }

    /**
     * The ClamAV job ledger, newest first, one client (filters: device, job kind, job state). Needs `security.view`.
     *
     * @param ?string $kind `scan`, `status` or `quarantine`
     * @param ?string $state a job state: queued, running, succeeded, failed, timed_out, cancelled, expired or refused
     * @return array{total:int,rows:list<array<string,mixed>>}
     */
    public function history(?int $actorUserId, int $clientId, ?int $deviceId, ?string $kind, ?string $state, int $limit, int $offset): array
    {
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $where = 'c.client_id = ?';
        $p = [$clientId];
        if ($deviceId !== null) {
            $where .= ' AND c.device_id = ?';
            $p[] = $deviceId;
        }
        if ($kind !== null) {
            $where .= ' AND c.type = ?';
            $p[] = 'clamav_' . $kind;
        }
        if ($state !== null) {
            $where .= ' AND j.state = ?';
            $p[] = $state;
        }
        $from = 'FROM clamav_job c LEFT JOIN endpoint_agent_jobs j ON j.job_id = c.job_id WHERE ' . $where;
        $total = (int) $this->sql->val('SELECT COUNT(*) ' . $from, $p);
        $rows = $this->sql->all('SELECT c.job_id, c.device_id, c.type, c.source, c.intent, c.created_at, c.applied_at, c.result, c.scanned_files, c.infected_files, c.ended_at, j.state, j.started_at, j.finished_at '
            . $from . ' ORDER BY c.created_at DESC, c.job_id DESC LIMIT ' . max(1, min(self::HISTORY_MAX, $limit)) . ' OFFSET ' . max(0, $offset), $p);

        return ['total' => $total, 'rows' => $rows];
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
        if ($led === null) {
            return false;
        }
        $token = bin2hex(random_bytes(8));   // this call's claim: only the claim holder gives it back or finishes it
        if ($led['applied_at'] !== null) {
            // A scan applied without a report (a job given up as lost, then the real report came) is applied again, once, when the report is here.
            if ((string) $led['type'] !== ClamAvProtocol::JOB_SCAN || (string) $led['result'] !== self::NO_REPORT || (string) ($job['output'] ?? '') === ''
                || $this->sql->run('UPDATE clamav_job SET result = NULL, applied_at = ?, apply_done_at = NULL, apply_token = ? WHERE job_id = ? AND result = ?', [$this->sql->utcNow(), $token, (string) $job['job_id'], self::NO_REPORT]) !== 1) {
                return false;
            }
        } elseif ($this->sql->run('UPDATE clamav_job SET applied_at = ?, apply_token = ? WHERE job_id = ? AND applied_at IS NULL', [$this->sql->utcNow(), $token, (string) $job['job_id']]) !== 1) {
            return false;
        }
        $failed = (string) $job['state'] !== 'succeeded';
        $out = (string) ($job['output'] ?? '');
        try {
            switch ((string) $led['type']) {
                case ClamAvProtocol::JOB_STATUS:
                    if (!$failed) {
                        $this->applyStatus($dev, $out);
                    }
                    break;
                case ClamAvProtocol::JOB_SCAN:
                    $this->applyScan($dev, $led, $out, (string) $job['state']);
                    break;
                case ClamAvProtocol::JOB_QUARANTINE:
                    $this->applyQuarantine($dev, $led, $out, (string) $job['state']);
                    break;
            }
        } catch (\Throwable $e) {
            // The claim is given back so the housekeeping pass tries again (at most MAX_APPLY_ATTEMPTS times); applying is repeatable, see giveBack().
            error_log('clamav apply failed: ' . get_class($e));
            $this->giveBack($led, $token);

            return false;
        }
        $this->sql->run('UPDATE clamav_job SET apply_done_at = ?, apply_token = NULL WHERE job_id = ? AND apply_token = ?', [$this->sql->utcNow(), (string) $job['job_id'], $token]);

        return true;
    }

    /**
     * An apply that threw: the claim is given back (`applied_at` and the claim token NULL, one more attempt counted, the next try spaced out by
     * {@see APPLY_DELAYS}) while fewer than {@see MAX_APPLY_ATTEMPTS} attempts failed; the attempt that reaches the limit ends the job as `apply_failed`. Only the holder of
     * the claim token can give it back, so a slow worker cannot undo the claim of a second one. Repeating an apply is safe: findings, details and ledger rows are
     * upserts keyed on the finding or the job, and an alert is keyed on its subject (see {@see ClamAvActionAlerts::open()}). Only errors of the data count here: a failed
     * alert never reaches this point, it is kept pending by the alert service.
     *
     * @param array<string,mixed> $led
     */
    private function giveBack(array $led, string $token): void
    {
        $id = (string) $led['job_id'];
        $n = (int) $this->sql->val('SELECT apply_attempts FROM clamav_job WHERE job_id = ?', [$id]);
        $after = $this->sql->utcAt(self::APPLY_DELAYS[min($n, count(self::APPLY_DELAYS) - 1)]);
        if ($this->sql->run('UPDATE clamav_job SET applied_at = NULL, apply_token = NULL, apply_attempts = apply_attempts + 1, apply_not_before = ? WHERE job_id = ? AND apply_token = ? AND apply_done_at IS NULL AND apply_attempts + 1 < ?', [$after, $id, $token, self::MAX_APPLY_ATTEMPTS]) === 1) {
            return;
        }
        $this->giveUp($led, $token);
    }

    /**
     * The job ends as `apply_failed` (one audit entry, never retried). For a scan the device gets a finding that says its scan result could not be saved and the
     * computer should be scanned again (`cs:<device>`, kind `scan_result_lost`); it is resolved by the next scan of the device that is applied.
     *
     * @param array<string,mixed> $led
     */
    private function giveUp(array $led, string $token): void
    {
        $id = (string) $led['job_id'];
        if ($this->sql->val('SELECT COUNT(*) FROM clamav_job WHERE job_id = ? AND apply_done_at IS NULL AND apply_token = ?', [$id, $token]) === 0) {
            return;   // not this claim any more
        }
        if ((string) $led['type'] === ClamAvProtocol::JOB_SCAN) {
            // The device's notice comes first: the job is marked done only once it exists. If it cannot be written now the claim stays and the housekeeping pass
            // (the stale take-back, which gives up again) writes it later.
            try {
                $client = (int) $led['client_id'];
                $now = new \DateTimeImmutable('@' . $this->sql->time());
                $fid = $this->findings->record(new SecurityFinding(ClamAvProtocol::PROVIDER, $client, (int) $led['device_id'], Severity::High, self::KIND_RESULT_LOST,
                    'A ClamAV scan result could not be saved. Scan this computer again.', '', $now, $now, 'cs:' . (int) $led['device_id']));
                $this->reopenIgnored($client, $fid);
            } catch (\Throwable $e) {
                error_log('clamav: the lost-result finding could not be written: ' . get_class($e));

                return;
            }
        }
        if ($this->sql->run("UPDATE clamav_job SET apply_done_at = ?, result = 'apply_failed', apply_attempts = apply_attempts + 1, apply_token = NULL WHERE job_id = ? AND apply_done_at IS NULL AND apply_token = ?", [$this->sql->utcNow(), $id, $token]) === 1) {
            $this->audit->record('clamav.job.apply_failed', null, 'endpoint_agent_device', (int) $led['device_id'], 'A ClamAV job result could not be applied; it is not tried again',
                ['client_id' => (int) $led['client_id'], 'device_id' => (int) $led['device_id'], 'job_id' => $id, 'type' => (string) $led['type'], 'attempts' => self::MAX_APPLY_ATTEMPTS]);
        }
    }

    /** A finding a person ignored is open again (the system applies the report of a scan, not a person); audited as a status change without an actor. */
    private function reopenIgnored(int $client, int $id): void
    {
        if ($this->sql->run("UPDATE security_finding SET status = 'open', status_by = NULL, status_at = ? WHERE client_id = ? AND id = ? AND status = 'ignored'", [$this->sql->utcNow(), $client, $id]) === 1) {
            $this->audit->record(SecurityAudit::FINDING_STATUS_CHANGED, null, 'security_finding', $id, 'Security finding status changed to open', ['client_id' => $client, 'from' => 'ignored', 'to' => 'open']);
        }
    }

    /**
     * Takes back the jobs whose apply was claimed (by this code: they carry a claim token) more than {@see STALE_APPLY_SECONDS} ago and never finished (the PHP process
     * was killed or ran out of memory between the claim and its end): one conditional UPDATE, so two housekeeping runs cannot both take the same row; each take-back
     * counts as an attempt. A row that has used its attempts ends as `apply_failed`. A row claimed by an older version has no token and is left alone.
     */
    private function recoverStale(): void
    {
        $cut = $this->sql->utcAt(-self::STALE_APPLY_SECONDS);
        $last = self::MAX_APPLY_ATTEMPTS - 1;
        $exhausted = $this->sql->all('SELECT job_id, client_id, device_id, type, apply_token FROM clamav_job WHERE apply_token IS NOT NULL AND applied_at IS NOT NULL AND applied_at < ? AND apply_done_at IS NULL AND apply_attempts >= ? LIMIT 100', [$cut, $last]);
        foreach ($exhausted as $led) {
            $this->giveUp($led, (string) $led['apply_token']);
        }
        $this->sql->run('UPDATE clamav_job SET applied_at = NULL, apply_token = NULL, apply_not_before = NULL, apply_attempts = apply_attempts + 1 WHERE apply_token IS NOT NULL AND applied_at IS NOT NULL AND applied_at < ? AND apply_done_at IS NULL AND apply_attempts < ?', [$cut, $last]);
    }

    /**
     * Apply finished jobs not applied yet (a listener that failed, a late result). A job lost without a result is given an hour to arrive.
     *
     * @param callable(int):?array<string,mixed> $deviceLookup device id => device row
     */
    public function applyPending(int $limit, callable $deviceLookup): int
    {
        $this->recoverStale();
        $rows = $this->sql->all("SELECT j.* FROM clamav_job c JOIN endpoint_agent_jobs j ON j.job_id = c.job_id
            WHERE (c.applied_at IS NULL OR (c.type = '" . ClamAvProtocol::JOB_SCAN . "' AND c.result = '" . self::NO_REPORT . "' AND j.output IS NOT NULL AND j.output <> '')) AND j.state IN ('succeeded','failed','timed_out','cancelled','expired','refused')
              AND NOT (COALESCE(j.reason, '') IN ('result_lost','no_result_by_deadline','never_started') AND j.finished_at > ?)
              AND (c.apply_not_before IS NULL OR c.apply_not_before <= ?) ORDER BY c.created_at LIMIT " . max(1, min(500, $limit)), [$this->sql->utcAt(-3600), $this->sql->utcNow()]);
        $n = 0;
        foreach ($rows as $j) {
            $dev = $deviceLookup((int) $j['device_id']);
            if ($dev === null) {
                $this->sql->run("UPDATE clamav_job SET applied_at = COALESCE(applied_at, ?), apply_done_at = COALESCE(apply_done_at, ?), apply_token = NULL, result = CASE WHEN result = '" . self::NO_REPORT . "' THEN 'error' ELSE result END WHERE job_id = ?", [$this->sql->utcNow(), $this->sql->utcNow(), $j['job_id']]);
                continue;
            }
            $n += $this->applyJob($dev, $j) ? 1 : 0;
        }
        $this->alerts?->openPending($deviceLookup);   // alerts the host could not take earlier
        $this->alerts?->closeResolved();   // an alert of a failed quarantine whose finding was resolved or ignored meanwhile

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
     * Applies the report of a scan job. Every decision uses the SERVER's time of receipt (a device's clock only travels in {@see ScanResult} as information: a wrong
     * clock can neither hide a finding nor make one look old). A report is read whatever the job's state says: the result of a scan that came late or after the
     * deadline (`failed`, `timed_out`) still counts, and `clamav.scan.late` is audited. A scan that ran but whose report cannot be read at all, or came back empty
     * although the job succeeded, leaves the device's "detections could not be listed" finding: never nothing.
     *
     * @param array<string,mixed> $dev
     * @param array<string,mixed> $led
     */
    private function applyScan(array $dev, array $led, string $out, string $state): void
    {
        $client = (int) $dev['client_id'];
        $device = (int) $dev['device_id'];
        $seen = new \DateTimeImmutable('@' . $this->sql->time());
        $ended = $this->sql->utcNow();
        $scanned = $infected = null;
        $r = $out === '' ? null : ScanResult::fromReport($out);
        if ($r === null) {
            $result = $state === 'cancelled' ? 'cancelled' : self::NO_REPORT;
            if ($state === 'succeeded') {
                $this->recordUnlisted($client, $device, $seen, ['the scan finished but sent no report']);
            }
        } elseif (is_string($r)) {
            $result = $r === 'cancelled' ? 'cancelled' : 'error';
            if (in_array($r, ['unreadable', 'output_too_large', 'output_cap_too_small'], true) && in_array($state, ['succeeded', 'failed', 'timed_out'], true)) {
                $this->recordUnlisted($client, $device, $seen, ['the scan report could not be read']);
            }
        } else {
            $result = $r->state();
            $scanned = $r->scannedReported ? $r->scannedFiles : null;
            $infected = $r->infectedFiles;
            $detailError = null;
            foreach ($r->findings as $f) {
                // `cu:` the agent flags the entry itself (its line may be forged); `ca:` with the title prefix: no proof (an agent from before `verified`, or one that did
                // not verify this file); `ca:` without it: the agent says a separate scan of exactly that file confirmed it.
                $flagged = isset($f['unverified']);
                $unverified = $flagged || !isset($f['verified']);
                // The title leaves the application (alerts, tickets, webhooks): it shows the path redacted. The exact path stays in the detail row, for the quarantine.
                $shown = Redactor::redact($f['path'], true, false);   // a 64-digit hex file name is a name, not a secret
                $id = $this->findings->record(new SecurityFinding(ClamAvProtocol::PROVIDER, $client, $device, Severity::High, 'malware',
                    mb_substr(($unverified ? ClamAvProtocol::UNVERIFIED_PREFIX : '') . $f['threat'] . ' in ' . $shown, 0, 300), '', $seen, $seen, ($flagged ? 'cu:' : 'ca:') . sha1($device . '|' . $f['path'] . '|' . $f['threat'])));
                // The detail rows (exact path, hash, the proof) are extra: if they cannot be written the finding and the rest of the scan are saved all the same, with one
                // log entry. A finding without its record reads as unverified, the safe side.
                try {
                    $this->details->notePath($client, $id, $shown === $f['path'] ? '' : $f['path']);
                    $this->details->noteScan($client, $id, $f['sha256'] ?? '', $unverified, isset($f['verified']));
                } catch (\Throwable $e) {
                    $detailError = get_class($e);
                }
            }
            if ($detailError !== null) {
                error_log('clamav: finding details could not be written: ' . $detailError);
            }
            if ($r->unlistedDetections()) {
                $why = [];
                if ($r->findingsAmbiguous) {
                    $why[] = 'the scanner\'s output could not be read with certainty';
                }
                if ($r->unlistedCount() > 0) {
                    $why[] = $r->unlistedCount() . ' infected ' . ($r->unlistedCount() === 1 ? 'file' : 'files') . ' beyond the list';
                }
                $this->recordUnlisted($client, $device, $seen, $why);
            }
            $this->resolveResultLost($client, $device, $led);
            if ($state !== 'succeeded') {
                $this->audit->record('clamav.scan.late', $led['requested_by'] === null ? null : (int) $led['requested_by'], 'endpoint_agent_device', $device, 'ClamAV scan result received after the job was closed',
                    ['client_id' => $client, 'device_id' => $device, 'job_id' => (string) $led['job_id'], 'job_state' => $state, 'infected_files' => $r->infectedFiles]);
            }
        }
        $this->sql->run('UPDATE clamav_job SET result = ?, scanned_files = ?, infected_files = ?, ended_at = ? WHERE job_id = ?', [$result, $scanned, $infected, $ended, (string) $led['job_id']]);
    }

    /**
     * A scan of the device was applied: the notice that an earlier scan result was lost is done (resolved, audited, also when a person acknowledged it) only when this
     * scan settles it: it was created after the lost scan(s) of the last 30 days and covers their paths (a path is covered by the same path or a parent, recursively; a
     * root covers everything on its drive). When the paths of a lost scan are not known only a scan of a filesystem root (`/` or a drive root) counts.
     *
     * @param array<string,mixed> $led the ledger row of the scan that was applied
     */
    private function resolveResultLost(int $client, int $device, array $led): void
    {
        $id = $this->sql->val("SELECT id FROM security_finding WHERE client_id = ? AND provider = ? AND device_id = ? AND external_id = ? AND status IN ('open','acknowledged')", [$client, ClamAvProtocol::PROVIDER, $device, 'cs:' . $device]);
        if ($id === null) {
            return;
        }
        $lost = $this->sql->all("SELECT c.created_at, j.params_json FROM clamav_job c LEFT JOIN endpoint_agent_jobs j ON j.job_id = c.job_id
            WHERE c.device_id = ? AND c.type = ? AND c.result = 'apply_failed' AND c.created_at > ?", [$device, ClamAvProtocol::JOB_SCAN, $this->sql->utcAt(-30 * 86400)]);
        $now = $this->scanPathsOf((string) $this->sql->val('SELECT params_json FROM endpoint_agent_jobs WHERE job_id = ?', [(string) $led['job_id']]));
        $scanned = $now === null ? [] : $now[0];
        $root = false;
        foreach ($scanned as $p) {
            $root = $root || $p === '/' || preg_match('~^[A-Za-z]:[\\\\/]?$~D', $p) === 1;
        }
        $need = $lost === [] ? null : [];
        foreach ($lost as $l) {
            if ((string) $l['created_at'] >= (string) $led['created_at']) {
                return;   // this scan is not newer than a lost one
            }
            $paths = $this->scanPathsOf((string) ($l['params_json'] ?? ''));
            if ($paths === null) {
                $need = null;
            } elseif ($need !== null) {
                $need = array_merge($need, $paths[0]);
            }
        }
        if ($need === null) {
            if (!$root) {
                return;   // the lost paths are not known: only a scan of a root counts
            }
        } else {
            $recursive = $now[1] ?? true;
            foreach ($need as $path) {
                $ok = false;
                foreach ($scanned as $sp) {
                    $ok = $ok || self::covers($sp, $path, $recursive);
                }
                if (!$ok) {
                    return;
                }
            }
        }
        if ($this->sql->run("UPDATE security_finding SET status = 'resolved', status_by = NULL, status_at = ? WHERE client_id = ? AND id = ? AND status IN ('open','acknowledged')", [$this->sql->utcNow(), $client, (int) $id]) === 1) {
            $this->audit->record(SecurityAudit::FINDING_STATUS_CHANGED, null, 'security_finding', (int) $id, 'Security finding status changed to resolved', ['client_id' => $client, 'to' => 'resolved']);
        }
    }

    /** @return array{0:list<string>,1:bool}|null the paths and the recursive flag of a scan job's params, or null when they cannot be read */
    private function scanPathsOf(string $paramsJson): ?array
    {
        $p = json_decode($paramsJson, true);
        if (!is_array($p) || !is_string($p['paths'] ?? null) || trim($p['paths']) === '') {
            return null;
        }

        return [array_values(array_filter(array_map('trim', explode("\n", $p['paths'])), static fn (string $x): bool => $x !== '')), ($p['recursive'] ?? true) !== false];
    }

    private static function covers(string $scanned, string $path, bool $recursive): bool
    {
        $a = rtrim($scanned, '/\\');
        $b = rtrim($path, '/\\');
        if (strcasecmp($a, $b) === 0) {
            return true;
        }
        if (!$recursive) {
            return false;
        }
        $sep = strlen($b) > strlen($a) ? $b[strlen($a)] : '';

        return ($sep === '/' || $sep === '\\' || $a === '') && strncasecmp($b, $a, strlen($a)) === 0;
    }

    /**
     * The one finding per device that says "this device has detections that could not be listed" (external id `cl:<device>`). It is opened again when a later scan
     * reports such detections and a person had ignored it (an acknowledged one stays acknowledged); a resolved one reopens as any finding does.
     *
     * @param list<string> $why
     */
    private function recordUnlisted(int $client, int $device, \DateTimeImmutable $seen, array $why): void
    {
        $id = $this->findings->record(new SecurityFinding(ClamAvProtocol::PROVIDER, $client, $device, Severity::High, 'malware',
            mb_substr('Detections on this device could not be listed (' . implode('; ', $why) . ')', 0, 300), '', $seen, $seen, 'cl:' . $device));
        $this->reopenIgnored($client, $id);
    }

    /**
     * Applies the report of a quarantine, restore or delete job. What the agent answers must be what the server asked (the ledger's intent): a report for another
     * action, an item that is not the one asked about, or a finding or record that is not this client's and this device's is never applied, it is a failure.
     *
     * @param array<string,mixed> $dev
     * @param array<string,mixed> $led
     */
    private function applyQuarantine(array $dev, array $led, string $out, string $state): void
    {
        $r = $out === '' ? null : (json_decode($out, true) ?? false);   // null: the device said nothing; false: it said something that is not JSON
        if ($state !== 'succeeded' || !is_array($r) || ($r['ok'] ?? false) !== true || !is_string($r['action'] ?? null)) {
            $this->applyActionFailure($dev, $led, $state, $r);

            return;
        }
        $client = (int) $dev['client_id'];
        $device = (int) $dev['device_id'];
        $by = $led['requested_by'] === null ? null : (int) $led['requested_by'];
        $intent = (string) $led['intent'];
        $asked = $intent === 'quarantine' ? 'quarantine' : ($intent === 'delete' ? 'delete' : ($intent === 'restore' || $intent === 'false_positive' ? 'restore' : ''));
        $item = is_array($r['item'] ?? null) ? $r['item'] : [];
        $id = is_string($item['id'] ?? null) && preg_match(ClamAvProtocol::ITEM_ID_RE, $item['id']) === 1 ? $item['id'] : null;
        if ($asked === '' || $r['action'] !== $asked || $id === null) {
            $this->applyActionFailure($dev, $led, $state, ['ok' => false, 'detail' => $r['action'] !== $asked || $asked === '' ? 'action_mismatch' : 'unrecognised']);

            return;
        }
        if ($asked === 'quarantine') {
            $findingId = $led['ref_id'] === null ? null : (int) $led['ref_id'];
            if ($findingId !== null && !$this->findingExists($client, $device, $findingId)) {
                $findingId = null;   // not a ClamAV finding of this client's device: the item is recorded, no finding is touched
            }
            $recId = $this->quarantine->record($client, $device, $id, is_string($item['original_path'] ?? null) ? $item['original_path'] : '', is_string($item['sha256'] ?? null) ? $item['sha256'] : '', is_int($item['size'] ?? null) ? $item['size'] : 0, is_string($item['threat'] ?? null) ? $item['threat'] : '', $findingId, $by);
            // Other hard links to the content: the agent says so with `hard_linked` (the number of other links left; `true` when it does not count them).
            // Anything but absent, false or 0 is read as "links remain".
            $hard = $item['hard_linked'] ?? $r['hard_linked'] ?? null;
            $remain = $hard !== null && $hard !== false && $hard !== 0;
            $links = is_int($hard) && $hard > 0 ? $hard : null;
            $meta = ['client_id' => $client, 'device_id' => $device];
            if ($remain) {
                $meta += ['hard_links_remain' => true, 'links_remaining' => $links];
            }
            $this->audit->record('clamav.quarantine.quarantined', $by, 'clamav_quarantine', $recId, 'ClamAV quarantined a file', $meta);
            if ($findingId !== null) {
                if ($remain) {
                    // The file that was named is held, but the content is still reachable under another name: the finding stays open and says so.
                    $this->details->recordOutcome($client, $findingId, FindingOutcome::LINKS_REMAIN, 'hard_linked', $links, (string) $led['job_id']);
                    $this->raise($dev, $led, $findingId, null, 'quarantine', 'hard_linked', FindingOutcome::LINKS_REMAIN, $links, 'warning');
                } elseif ($by !== null) {
                    $this->findings->setStatus($by, $client, $findingId, FindingStatus::Resolved);
                    $this->details->clearOutcome($client, $findingId);
                }
            }
            if (!$remain) {
                if ($findingId !== null) {
                    $this->alerts?->close($client, ClamAvActionAlerts::findingKey($findingId));
                }
                if (is_string($item['original_path'] ?? null)) {
                    $this->alerts?->close($client, ClamAvActionAlerts::pathKey($device, $item['original_path']));
                }
            }

            return;
        }
        // restore or delete: the record must be this device's and the item the one asked about
        $recId = $led['ref_id'] === null ? 0 : (int) $led['ref_id'];
        $rec = $recId <= 0 ? null : $this->sql->one('SELECT item_id, finding_id FROM clamav_quarantine WHERE client_id = ? AND device_id = ? AND id = ?', [$client, $device, $recId]);
        if ($rec === null || !hash_equals((string) $rec['item_id'], $id)) {
            $this->applyActionFailure($dev, $led, $state, ['ok' => false, 'detail' => 'action_mismatch']);

            return;
        }
        $to = match ($intent) {
            'false_positive' => QuarantineStatus::FalsePositive,
            'restore' => QuarantineStatus::Restored,
            default => QuarantineStatus::Deleted,
        };
        $this->quarantine->setStatus($by, $client, $recId, $to, false);
        $this->alerts?->close($client, ClamAvActionAlerts::recordKey($recId));
        if ($rec['finding_id'] !== null && $this->findingExists($client, $device, (int) $rec['finding_id'])) {
            $this->details->clearOutcome($client, (int) $rec['finding_id']);   // a restore_failed (or delete_failed) of an earlier attempt no longer holds
        }
    }

    /**
     * A quarantine, restore or delete job that did not go through (the job failed, timed out, expired, was refused or cancelled, or its report says `ok` false or
     * cannot be read): it is recorded, never ignored. Nothing about the item changes (the finding stays as it was, a record stays held); the reason is a closed code
     * (the agent's own `detail` when it is `[a-z0-9_]` only, else the job state, else `unrecognised`; free text from the device is never kept); the finding it
     * belongs to gets the outcome ({@see FindingOutcome}); the audit log gets `clamav.<quarantine|restore|delete>.failed` (ids and the reason, never a path); and
     * `rmm.security.alert_opened` is published.
     *
     * @param array<string,mixed> $dev
     * @param array<string,mixed> $led
     */
    private function applyActionFailure(array $dev, array $led, string $state, mixed $report): void
    {
        $detail = is_array($report) && array_key_exists('detail', $report) ? $report['detail'] : null;
        if ($report === null) {
            $reason = $state === 'succeeded' ? 'unrecognised' : $state;
        } elseif (!is_array($report)) {
            $reason = 'unrecognised';
        } elseif ($detail === null) {
            $reason = $state === 'succeeded' ? 'unrecognised' : $state;
        } else {
            $reason = is_string($detail) && preg_match('/^[a-z0-9_]{1,40}$/D', $detail) === 1 ? $detail : 'unrecognised';
        }
        if (preg_match('/^[a-z0-9_]{1,40}$/D', $reason) !== 1) {
            $reason = 'unrecognised';
        }
        $client = (int) $dev['client_id'];
        $intent = (string) $led['intent'];
        $ref = $led['ref_id'] === null ? null : (int) $led['ref_id'];
        $action = $intent === 'delete' ? 'delete' : ($intent === 'restore' || $intent === 'false_positive' ? 'restore' : 'quarantine');
        $findingId = null;
        $recordId = null;
        if ($action === 'quarantine') {
            $findingId = $ref !== null && $this->findingExists($client, (int) $dev['device_id'], $ref) ? $ref : null;
        } elseif ($ref !== null) {
            $row = $this->sql->one('SELECT id, finding_id FROM clamav_quarantine WHERE client_id = ? AND device_id = ? AND id = ?', [$client, (int) $dev['device_id'], $ref]);
            if ($row !== null) {
                $recordId = $ref;
                $findingId = $row['finding_id'] !== null && $this->findingExists($client, (int) $dev['device_id'], (int) $row['finding_id']) ? (int) $row['finding_id'] : null;
            }
        }
        $outcome = $action === 'restore' ? FindingOutcome::RESTORE_FAILED : ($action === 'delete' ? FindingOutcome::DELETE_FAILED : ($reason === 'sha256_mismatch' ? FindingOutcome::FILE_CHANGED : FindingOutcome::QUARANTINE_FAILED));
        if ($findingId !== null) {
            $this->details->recordOutcome($client, $findingId, $outcome, $reason, null, (string) $led['job_id']);
        }
        $this->audit->record('clamav.' . $action . '.failed', $led['requested_by'] === null ? null : (int) $led['requested_by'], 'endpoint_agent_device', (int) $dev['device_id'], 'ClamAV ' . $action . ' did not go through',
            ['client_id' => $client, 'device_id' => (int) $dev['device_id'], 'job_id' => (string) $led['job_id'], 'job_state' => $state, 'reason' => $reason, 'finding_id' => $findingId, 'record_id' => $recordId]);
        $this->raise($dev, $led, $findingId, $recordId, $action, $reason, $outcome, null, 'error');
    }

    /** A ClamAV finding of this client's device: an id from the ledger or from a record is never trusted without it. */
    private function findingExists(int $clientId, int $deviceId, int $findingId): bool
    {
        return $this->sql->val('SELECT id FROM security_finding WHERE client_id = ? AND provider = ? AND device_id = ? AND id = ?', [$clientId, ClamAvProtocol::PROVIDER, $deviceId, $findingId]) !== null;
    }

    /**
     * Opens the alert of an action that did not go through ({@see ClamAvActionAlerts::open()}: one per finding, held item or file, so a retry that fails again opens
     * nothing). Fields of the `rmm.security.alert_opened` event beyond the common ones: `finding_id` (or null), `action` (`quarantine`, `restore`, `delete`) and
     * `reason` (the closed code). Needs the optional bridge; never throws.
     *
     * @param array<string,mixed> $dev
     * @param array<string,mixed> $led
     */
    private function raise(array $dev, array $led, ?int $findingId, ?int $recordId, string $action, string $reason, string $outcome, ?int $links, string $severity): void
    {
        if ($this->alerts === null) {
            return;
        }
        try {
            $alertFinding = null;
            if ($action === 'quarantine') {
                $key = null;
                if ($findingId !== null) {
                    $key = ClamAvActionAlerts::findingKey($findingId);
                    $alertFinding = $findingId;
                } else {
                    // A file without a finding: one alert per file. The file being gone ends it (there is nothing left to quarantine); a finding that names the file is
                    // looked up so that resolving it closes the alert too.
                    $params = json_decode((string) $this->sql->val('SELECT params_json FROM endpoint_agent_jobs WHERE job_id = ?', [(string) $led['job_id']]), true);
                    if (is_array($params) && is_string($params['path'] ?? null)) {
                        $key = ClamAvActionAlerts::pathKey((int) $dev['device_id'], $params['path']);
                        if ($reason === 'not_found') {
                            $this->alerts->close((int) $dev['client_id'], $key);

                            return;
                        }
                        if (is_string($params['threat'] ?? null)) {
                            $fid = $this->sql->val('SELECT id FROM security_finding WHERE client_id = ? AND provider = ? AND device_id = ? AND external_id = ?',
                                [(int) $dev['client_id'], ClamAvProtocol::PROVIDER, (int) $dev['device_id'], 'ca:' . sha1((int) $dev['device_id'] . '|' . $params['path'] . '|' . $params['threat'])]);
                            $alertFinding = $fid === null ? null : (int) $fid;
                        }
                    }
                }
            } else {
                $key = $recordId === null ? null : ClamAvActionAlerts::recordKey($recordId);
            }
            $key ??= 'clamav:job:' . (string) $led['job_id'];
            $this->alerts->open($dev, $key, $alertFinding, $severity, 'ClamAV: ' . FindingOutcome::describe($outcome, $reason, $links), ['finding_id' => $findingId, 'action' => $action, 'reason' => $reason]);
        } catch (\Throwable $e) {
            error_log('clamav: alert failed: ' . get_class($e));   // the apply is not repeated for an alert: open() keeps it pending when it can
        }
    }
}
