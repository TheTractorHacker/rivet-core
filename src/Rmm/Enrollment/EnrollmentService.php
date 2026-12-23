<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Enrollment;

use RivetCore\Database\TransactionGuard;
use RivetCore\Rmm\Assets\DeviceTypeClassifier;
use RivetCore\Rmm\Assets\DeviceTypes;
use RivetCore\Rmm\Capacity\HerdControl;
use RivetCore\Rmm\Contracts\RmmAssetsInterface;
use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Contracts\RmmTenancyInterface;
use RivetCore\Rmm\Http\ApiError;
use RivetCore\Rmm\Link\RmmLinker;
use RivetCore\Rmm\RmmProtocol;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\RmmEvent;
use RivetCore\Rmm\Support\RmmCache;
use RivetCore\Rmm\Support\RmmEventPublisher;
use RivetCore\Rmm\Support\Sql;

/**
 * Enrollment tokens, device enrollment and the asset-identity rules.
 *
 * IDENTITY POLICY:
 *  - A device is identified by its server-assigned device_id, which survives reconnects, agent updates, re-enrollment and reinstall.
 *  - Same install_id enrolling again                      -> same device, credential rotated.
 *  - New install_id but same machine_guid or same serial  -> reinstall of the same machine: same device, credential rotated.
 *  - machine_guid and serial both present and both different from the stored device while install_id matches -> 409 conflict.
 *  - Asset linking uses stable identifiers only: serial, then MAC. A hostname match alone is only ever a suggestion, never a link.
 *    Several strong matches, disagreeing matches, a match outside the token's client, or an asset that another live device
 *    already owns are NOT merged: the device waits in pending_approval for an administrator.
 *
 * @api
 */
final class EnrollmentService
{
    private const EXHAUSTED = 'This enrollment token has no uses left.';

    /** CORE-17: how many pending reinstalls of one linked device may wait at the same time. */
    public const REINSTALL_PENDING_MAX = 5;

    public function __construct(
        private readonly Sql $sql,
        private readonly RmmSettings $settings,
        private readonly RmmAssetsInterface $assets,
        private readonly RmmTenancyInterface $tenancy,
        private readonly RmmLinker $linker,
        private readonly RmmAuditInterface $audit,
        private readonly AttemptLog $attempts,
        private readonly bool $allowLinux = false,
        private readonly string $clientLabel = 'client',
        private readonly ?RmmEventPublisher $events = null,
        private readonly ?RmmCache $cache = null,
        private readonly ?HerdControl $herd = null,
        private readonly ?\RivetCore\Rmm\Store\RmmDataStores $stores = null,
    ) {
    }

    /** @var (\Closure(int,int,string):void)|null */
    private ?\Closure $afterEnroll = null;

    /**
     * Called after every successful enrollment (the device row exists and the answer is built) with (device id, enrollment token id, outcome: enrolled | re-enrolled | reinstalled).
     * It cannot change the answer and cannot make the enrollment fail: an exception is logged and dropped. Used by the auto-install planner.
     *
     * @param \Closure(int,int,string):void $f
     */
    public function onEnrolled(\Closure $f): void
    {
        $this->afterEnroll = $f;
    }

    /** @var (\Closure(int):void)|null */
    private ?\Closure $credentialEnded = null;

    /** Be told the device id when an enrollment decision ended a credential (rejected, dropped, replaced by a reinstall). RmmModule sets it. @internal */
    public function onCredentialEnded(?\Closure $listener): void
    {
        $this->credentialEnded = $listener;
    }

    /** @var (\Closure(int,int):(array<string,mixed>|null))|null */
    private ?\Closure $afterApprove = null;

    /**
     * Called after an administrator approved (linked) a pending device, with the device id and the approving user's id. Cannot change the outcome: an exception is logged and
     * dropped. Used by "install the Mesh agent after the device is approved" and to approve the device's own pending Mesh node with it. It may return `mesh_approved` / `mesh_note`,
     * which {@see resolvePending()} adds to its answer.
     *
     * @param \Closure(int,int):(array<string,mixed>|null) $f
     */
    public function onApproved(\Closure $f): void
    {
        $this->afterApprove = $f;
    }

    // ------------------------------------------------------------------ enrollment tokens

    /**
     * @param bool $managedExternally the machines this token enrolls are already managed by another RMM or patch tool (1.0.0-rc.59): each is created with
     *        `device_automation_disabled = 1` (see {@see DeviceService::setAutomationDisabled()}) and an audit row says so. Kept server-side by token in
     *        `endpoint_agent_installer_options.managed_externally`; the installer file and the device protocol do not carry it.
     * @return array{token_id:int,token:string} the plaintext token is shown once and never stored
     * @throws \InvalidArgumentException when the client does not exist, or `$managedExternally` is asked for before migration 0049 is applied
     */
    public function createToken(int $clientId, int $locationId, string $ring, int $ttlHours, int $maxUses, string $label, int $userId, bool $managedExternally = false): array
    {
        if ($this->tenancy->clientName($clientId) === null) {
            throw new \InvalidArgumentException('Choose the ' . $this->clientLabel . ' the devices belong to.');
        }
        if ($locationId > 0 && !$this->tenancy->locationInClient($locationId, $clientId)) {
            $locationId = 0;
        }
        $cfg = $this->settings->get();
        $ttlHours = max(1, min($ttlHours, (int) $cfg['enroll_max_ttl_h']));
        $maxUses = max(1, min($maxUses, RmmProtocol::ENROLL_MAX_USES));
        $ring = in_array($ring, RmmProtocol::RINGS, true) ? $ring : 'stable';
        $selector = bin2hex(random_bytes(6));
        $secret = bin2hex(random_bytes(20));
        $id = $this->sql->insert('INSERT INTO endpoint_agent_enrollment_tokens (token_selector, token_hash, label, client_id, location_id, ring, expires_at, max_uses, created_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [$selector, hash('sha256', $secret), mb_substr($label, 0, 100), $clientId, $locationId, $ring, $this->sql->utcAt($ttlHours * 3600), $maxUses, $userId, $this->sql->utcNow()]);
        if ($managedExternally) {
            try {
                $this->sql->run('INSERT INTO endpoint_agent_installer_options (token_id, managed_externally, created_at) VALUES (?, 1, ?) ON DUPLICATE KEY UPDATE managed_externally = 1', [$id, $this->sql->utcNow()]);
            } catch (\Throwable) {
                $this->revokeToken($id, $userId);   // migration 0049 not applied: never hand out a token that would silently ignore the choice

                throw new \InvalidArgumentException('The "managed by another RMM" option is not available until the database is updated.');
            }
        }

        return ['token_id' => $id, 'token' => RmmProtocol::ENROLL_TOKEN_PREFIX . '.' . $selector . '.' . $secret];
    }

    /** Whether devices enrolled with this token are created with Core automation switched off (false for an unknown token or before migration 0049). */
    public function tokenManagedExternally(int $tokenId): bool
    {
        try {
            return (int) $this->sql->val('SELECT managed_externally FROM endpoint_agent_installer_options WHERE token_id = ?', [$tokenId]) === 1;
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * A token issued with "managed by another RMM": switch automation off for the device it just placed (a new device, a re-enrollment or a reinstall alike; never
     * switched back on here) and write one audit row. A device that already had automation off writes nothing.
     *
     * @param array<string,mixed> $token the enrollment token row
     */
    private function applyManagedExternally(int $deviceId, array $token): void
    {
        if (!$this->tokenManagedExternally((int) $token['token_id'])) {
            return;
        }
        try {
            $changed = $this->sql->run('UPDATE endpoint_agent_devices SET device_automation_disabled = 1 WHERE device_id = ? AND device_automation_disabled = 0', [$deviceId]);
        } catch (\Throwable) {
            return;   // migration 0039 not applied: nothing to switch
        }
        if ($changed > 0) {
            $this->audit->record('Device Automation Disabled', "Automation disabled for device $deviceId at enrollment: token {$token['token_selector']} was issued as \"managed by another RMM\", so scheduled scripts, patch installs and software deployment never run on it",
                (int) $token['client_id'], 0);
        }
    }

    public function revokeToken(int $tokenId, int $userId): bool
    {
        return $this->sql->run('UPDATE endpoint_agent_enrollment_tokens SET revoked_at = ?, revoked_by = ? WHERE token_id = ? AND revoked_at IS NULL',
            [$this->sql->utcNow(), $userId, $tokenId]) > 0;
    }

    // ------------------------------------------------------------------ rate limiting (DB backed, so it works without Redis)

    private function checkRate(string $ip): void
    {
        $r = $this->attempts->byAddress(RmmProtocol::ENROLL_RATE_SALT, $ip, RmmProtocol::ENROLL_RATE_WINDOW_S);
        if ($r['failures'] >= RmmProtocol::ENROLL_RATE_MAX_FAILURES || $r['total'] >= RmmProtocol::ENROLL_RATE_MAX_ATTEMPTS) {
            throw new ApiError(429, 'rate_limited', 'Too many enrollment attempts. Try again later.', ['Retry-After' => (string) RmmProtocol::ENROLL_RATE_WINDOW_S]);
        }
    }

    private function recordAttempt(string $ip, bool $ok, string $reason, string $selector): void
    {
        $id = $this->attempts->insert(RmmProtocol::ENROLL_RATE_SALT, $ip, $ok, $reason, $selector);
        // CORE-API-3: past the instance-wide threshold the audit log is sampled, never the enrollment refused
        if (!$ok && ($tail = $this->attempts->auditSampling(AttemptLog::KIND_ENROLL, $id)) !== '') {
            $this->audit->record('Enrollment Failed', 'Enrollment attempt rejected (' . $reason . ') from ' . $ip . ($selector !== '' ? ' using token ' . substr($selector, 0, 12) : '') . ($tail ?? ''), 0, 0);
        }
    }

    // ------------------------------------------------------------------ the endpoint

    /**
     * @param array<string,mixed> $body the decoded request body
     * @return array<string,mixed> the 201 body
     * @throws ApiError
     */
    public function enroll(array $body, string $ip): array
    {
        $this->checkRate($ip);

        $tokenStr = $body['enrollment_token'] ?? null;
        $dev = $body['device'] ?? null;
        if (!is_string($tokenStr) || !is_array($dev)) {
            $this->recordAttempt($ip, false, 'malformed', '');
            throw new ApiError(422, 'invalid', 'enrollment_token and device are required');
        }
        $token = $this->authenticateToken($tokenStr, $ip);
        $this->herd?->clientBucket('enroll', (int) $token['client_id']);   // opt-in token bucket per client (client_bucket_burst): a tenant's returning fleet cannot starve the rest
        try {
            $d = DeviceValidator::validateDevice($dev, $this->allowLinux);
        } catch (ApiError $e) {
            $this->recordAttempt($ip, false, 'invalid_device', (string) $token['token_selector']);
            throw $e;
        }
        $os = ($dev['os'] ?? '') === 'linux' ? 'linux' : 'windows';

        try {
            // Done again as a whole when the database ends it (a deadlock, or an audit row another request wrote in between), so everything in it may only write to this
            // database: a new token per attempt, the asset, the audit rows; the signal of an ended credential waits for the commit.
            $result = TransactionGuard::run($this->sql->database(), function () use ($d, $token, $ip, $os): array {
                $now = $this->sql->utcNow();
                $used = $this->sql->run('UPDATE endpoint_agent_enrollment_tokens SET use_count = use_count + 1, last_used_at = ?
                    WHERE token_id = ? AND use_count < max_uses AND revoked_at IS NULL AND expires_at > ?', [$now, $token['token_id'], $now]);
                if ($used !== 1) {
                    throw new ApiError(403, 'forbidden', self::EXHAUSTED);
                }

                return $this->placeDevice($d, $os, $token, $ip);
            });
        } catch (ApiError $e) {
            $this->recordAttempt($ip, false, $e->errCode === 'forbidden' && $e->getMessage() === self::EXHAUSTED ? 'exhausted' : $e->errCode, (string) $token['token_selector']);
            throw $e;
        }

        $this->recordAttempt($ip, true, $result['event'], (string) $token['token_selector']);
        $this->cache?->invalidate(RmmCache::GROUP_FLEET);   // soft: enrollment can come in thousands, the dashboard keeps its cached figure while one request refreshes it
        $this->audit->record('Enrolled', 'Device ' . $result['device_id'] . ' (' . $d['hostname'] . ') ' . $result['event'] . ' with token ' . $token['token_selector'] . ', state ' . $result['status'],
            (int) $token['client_id'], (int) ($result['matched_asset_id'] ?? 0));
        $this->events?->emit(RmmEvent::DEVICE_ENROLLED, ['device_id' => $result['device_id'], 'asset_id' => $result['matched_asset_id'], 'client_id' => (int) $token['client_id'], 'hostname' => $d['hostname']],
            ['link_state' => $result['status'], 'os' => $os, 'outcome' => $result['event']]);

        if ($this->afterEnroll !== null) {
            try {
                ($this->afterEnroll)((int) $result['device_id'], (int) $token['token_id'], (string) $result['event']);
            } catch (\Throwable $e) {
                error_log('endpoint agent: after-enroll hook failed: ' . get_class($e));
            }
        }

        [, $pub, $kid] = $this->settings->signingKey();
        $cfg = $this->settings->get();

        return [
            'device_id' => $result['device_id'],
            'device_token' => $result['device_token'],
            'check_in_interval_s' => (int) $cfg['check_in_interval_s'],
            'server_time' => $this->sql->isoNow(),
            'status' => $result['status'],
            'matched_asset_id' => $result['matched_asset_id'],
            'signing_public_key' => $pub,
            'signing_key_id' => $kid,
            'config' => ['checks' => $this->settings->signedChecks(null, $os, (int) $result['device_id']), 'collect_interval_s' => (int) $cfg['collect_interval_s']] + ($this->settings->signedConfig() ? ['signed_config' => $this->settings->signedConfigLevel()] : []),
        ];
    }

    /**
     * @return array<string,mixed> the token row; every failure is a 401 and is recorded
     */
    private function authenticateToken(string $tokenStr, string $ip): array
    {
        $parts = explode('.', $tokenStr);
        $selector = '';
        $row = null;
        if (count($parts) === 3 && $parts[0] === RmmProtocol::ENROLL_TOKEN_PREFIX && preg_match(RmmProtocol::ENROLL_TOKEN_SELECTOR_RE . 'D', $parts[1]) === 1 && preg_match(RmmProtocol::ENROLL_TOKEN_SECRET_RE . 'D', $parts[2]) === 1) {
            $selector = $parts[1];
            $row = $this->sql->one('SELECT * FROM endpoint_agent_enrollment_tokens WHERE token_selector = ?', [$selector]);
        }
        // Always compare, even when nothing matched, so a miss costs the same as a near miss.
        $stored = (string) ($row['token_hash'] ?? str_repeat('0', 64));
        $given = hash('sha256', $parts[2] ?? '');
        $secretOk = hash_equals($stored, $given);
        if ($row === null || !$secretOk || ($row['kind'] ?? 'agent') !== 'agent') {   // RivetPanel tokens (kind 'panel') are never RMM enrollment tokens
            $this->recordAttempt($ip, false, 'invalid_token', $selector);
            throw new ApiError(401, 'invalid_token', 'Invalid enrollment token.');
        }
        if ($row['revoked_at'] !== null) {
            $this->recordAttempt($ip, false, 'revoked', $selector);
            throw new ApiError(401, 'revoked', 'This enrollment token was revoked.');
        }
        if (Sql::ts((string) $row['expires_at']) <= $this->sql->time()) {
            $this->recordAttempt($ip, false, 'expired', $selector);
            throw new ApiError(401, 'expired', 'This enrollment token has expired.');
        }

        return $row;
    }

    // ------------------------------------------------------------------ placement

    /**
     * @param array<string,mixed> $d validated device
     * @param array<string,mixed> $token
     * @return array{device_id:int,device_token:string,status:string,matched_asset_id:?int,event:string}
     */
    private function placeDevice(array $d, string $os, array $token, string $ip): array
    {
        $now = $this->sql->utcNow();
        $newToken = bin2hex(random_bytes(32));
        $hash = hash('sha256', $newToken);
        $expires = $this->sql->utcAt(RmmProtocol::DEVICE_TOKEN_VALID_DAYS * 86400);
        $macsJson = json_encode($d['macs']);
        $detected = DeviceTypeClassifier::classify($d + ['os' => $os]);
        $types = new DeviceTypes($this->sql);
        $hint = $types->hintForToken((int) $token['token_id']);

        // 1. Same install_id: re-enrollment.
        $dev = $this->sql->one('SELECT * FROM endpoint_agent_devices WHERE install_id = ? FOR UPDATE', [$d['install_id']]);
        $event = 're-enrolled';
        $crossClient = false;
        $reinstallOf = null;
        if ($dev !== null) {
            if (!self::sameClient($dev, $token) || ($dev['kind'] ?? 'agent') !== 'agent') {   // another client's row, or a RivetPanel device, is never taken over
                // install_id is unique, so another client's row cannot be duplicated; and it must not be taken over either.
                throw new ApiError(409, 'conflict', 'This install id is already bound to a different machine.');
            }
            $this->refuseIfBlocked($dev);
            if (self::identityConflict($dev, $d)) {
                throw new ApiError(409, 'conflict', 'This install id is already bound to a different machine.');
            }
            if ($d['machine_guid'] === null && $d['serial'] === null && ($dev['machine_guid'] !== null || $dev['serial'] !== null) && $dev['link_state'] === 'linked') {
                // CORE-17: the stored machine has an identity and this enrollment reports none, so the install id alone would rotate the credential of a
                // linked device. Refuse, and leave the row (and its real agent) untouched.
                throw new ApiError(409, 'conflict', 'This install id is already bound to a different machine.');
            }
        } else {
            // 2. Reinstall of a known machine: same machine_guid, else same serial.
            $dev = $this->findReinstall($d, (int) $token['client_id']);
            if ($dev !== null) {
                $this->refuseIfBlocked($dev);
                $event = 'reinstalled';
                if ($dev['link_state'] === 'linked') {
                    // CORE-17: a new install_id plus a known MachineGuid or serial is NOT proof of the same machine (both are readable by any user on the
                    // box and the enrollment token is multi-use). The linked row keeps its credential, its install id and its jobs, so the real agent keeps
                    // working; the newcomer becomes a pending device of its own that an administrator can approve (it then takes the row over) or reject.
                    $reinstallOf = $dev;
                    $dev = null;
                }
            } else {
                // The same machine identity under ANOTHER client (a cloned image, or an attempted takeover) never reuses that
                // device row: it becomes a new device of the token's client and waits for an administrator.
                $crossClient = $this->identityExistsElsewhere($d, (int) $token['client_id']);
            }
        }

        if ($dev !== null) {
            $this->sql->run('UPDATE endpoint_agent_devices SET install_id = ?, machine_guid = COALESCE(?, machine_guid), hostname = ?, os_version = ?, arch = ?,
                serial = COALESCE(?, serial), manufacturer = COALESCE(?, manufacturer), model = COALESCE(?, model), mac_addresses = ?, agent_version = ?,
                token_hash = ?, token_issued_at = ?, token_expires_at = ?, enroll_count = enroll_count + 1, enrolled_via_token_id = ?, last_ip = ?, last_seq = 0
                WHERE device_id = ?',
                [$d['install_id'], $d['machine_guid'], $d['hostname'], $d['os_version'], $d['arch'], $d['serial'], $d['manufacturer'], $d['model'], $macsJson,
                    $d['agent_version'], $hash, $now, $expires, $token['token_id'], substr($ip, 0, 64), $dev['device_id']]);
            // A reinstalled agent restarts its sequence numbers; the idempotency window restarts with it.
            $this->sql->run('DELETE FROM endpoint_agent_checkins WHERE device_id = ?', [$dev['device_id']]);
            $deviceId = (int) $dev['device_id'];
            $types->saveDetected($deviceId, $detected);
            $this->applyManagedExternally($deviceId, $token);
            $dev = $this->sql->one('SELECT * FROM endpoint_agent_devices WHERE device_id = ?', [$deviceId]) ?? $dev;
            if ($dev['link_state'] === 'linked' && !empty($dev['asset_id'])) {
                $asset = $this->assets->find((int) $dev['asset_id']);
                if ($asset === null || $asset['archived']) {
                    // The asset was retired or deleted while the device was away: needs a human decision, not a silent relink.
                    $this->sql->run("UPDATE endpoint_agent_devices SET link_state = 'pending_approval', match_reason = 'asset_retired' WHERE device_id = ?", [$deviceId]);
                    $dev['link_state'] = 'pending_approval';
                }
            }
            $status = $dev['link_state'] === 'linked' ? 'linked' : 'pending_approval';

            return ['device_id' => $deviceId, 'device_token' => $newToken, 'status' => $status,
                'matched_asset_id' => $dev['link_state'] === 'linked' ? (int) $dev['asset_id'] : null, 'event' => $event];
        }

        // 3. A brand-new device: capacity first, then decide its asset.
        $limit = (int) ($this->settings->get()['max_devices'] ?? 0);
        if ($limit > 0 && (int) $this->sql->val('SELECT COUNT(*) FROM endpoint_agent_devices WHERE revoked_at IS NULL AND retired_at IS NULL AND link_state <> \'panel\'') >= $limit) {
            throw new ApiError(403, 'device_limit', 'The device limit of this installation has been reached.');
        }
        if ($reinstallOf !== null) {
            // Up to REINSTALL_PENDING_MAX pending reinstalls of one linked row coexist (each is its own pending device with its own first_seen_at and last_ip, so the
            // administrator sees every one). A newer one never knocks out an older one while there is room; when the cap is reached the OLDEST is dropped and audited.
            $open = $this->sql->all("SELECT device_id FROM endpoint_agent_devices WHERE link_state = 'pending_approval' AND match_reason = 'reinstall_identity' AND revoked_at IS NULL
                AND JSON_VALUE(match_candidates_json, '$[0].device_id') = ? ORDER BY first_seen_at, device_id", [(string) $reinstallOf['device_id']]);
            while (count($open) >= self::REINSTALL_PENDING_MAX) {
                $drop = (int) array_shift($open)['device_id'];
                $this->sql->run("UPDATE endpoint_agent_devices SET revoked_at = ?, revoked_reason = 'dropped: more than " . self::REINSTALL_PENDING_MAX . " pending reinstalls of one device', link_state = 'rejected', token_hash = '' WHERE device_id = ?", [$now, $drop]);
                $this->credentialEnded?->__invoke($drop);
                $this->audit->record('Reinstall Dropped', "Pending reinstall $drop of device {$reinstallOf['device_id']} was dropped (the oldest of more than " . self::REINSTALL_PENDING_MAX . ' waiting)', (int) $reinstallOf['client_id'], (int) ($reinstallOf['asset_id'] ?? 0));
            }
            $match = ['asset_id' => null, 'status' => 'pending_approval', 'reason' => 'reinstall_identity',
                'candidates' => [['asset_id' => (int) ($reinstallOf['asset_id'] ?? 0), 'matched_by' => ['reinstall'], 'device_id' => (int) $reinstallOf['device_id']]]];
            $this->audit->record('Reinstall Held', 'Device ' . $reinstallOf['device_id'] . ' was enrolled again with a new install id (matched by machine id or serial only); the new enrollment waits for approval and the existing credential keeps working', (int) $reinstallOf['client_id'], (int) ($reinstallOf['asset_id'] ?? 0));
        } else {
            $match = $crossClient
                ? ['asset_id' => null, 'status' => 'pending_approval', 'reason' => 'cross_client_identity', 'candidates' => []]
                : $this->matchAsset($d, (int) $token['client_id']);
        }
        $assetId = null;
        $state = 'pending_approval';
        $status = $match['status'];
        $reason = $match['reason'];
        if ($match['asset_id'] !== null) {
            $assetId = $match['asset_id'];
            $state = 'linked';
            $status = 'linked';
        } elseif ($match['status'] === 'pending_approval' && $match['reason'] === 'no_match' && $this->settings->get()['unmatched_policy'] === 'auto_create') {
            $assetId = $this->createAsset($d, (int) $token['client_id'], (int) $token['location_id'], $hint, $detected);
            $state = 'linked';
            $status = 'linked';
            $reason = 'auto_created';
        }
        $deviceId = $this->sql->insert('INSERT INTO endpoint_agent_devices (install_id, machine_guid, hostname, os, os_version, arch, serial, manufacturer, model, mac_addresses,
            agent_version, asset_id, client_id, location_id, ring, link_state, match_reason, match_candidates_json, token_hash, token_issued_at, token_expires_at,
            enrolled_via_token_id, first_seen_at, last_ip, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [$d['install_id'], $d['machine_guid'], $d['hostname'], $os, $d['os_version'], $d['arch'], $d['serial'], $d['manufacturer'], $d['model'], $macsJson,
                $d['agent_version'], $assetId, (int) $token['client_id'], (int) $token['location_id'], $token['ring'], $state, $reason,
                $match['candidates'] !== [] ? json_encode($match['candidates']) : null, $hash, $now, $expires, $token['token_id'], $now, substr($ip, 0, 64), $now]);
        $types->saveDetected($deviceId, $detected);
        $this->applyManagedExternally($deviceId, $token);
        if ($assetId !== null) {
            $this->linker->ensure($deviceId, $assetId);
        }

        return ['device_id' => $deviceId, 'device_token' => $newToken, 'status' => $status, 'matched_asset_id' => $assetId, 'event' => 'enrolled'];
    }

    /** @param array<string,mixed> $dev */
    private function refuseIfBlocked(array $dev): void
    {
        if ($dev['revoked_at'] !== null || $dev['retired_at'] !== null) {
            throw new ApiError(403, 'forbidden', 'This device was ' . ($dev['revoked_at'] !== null ? 'revoked' : 'retired')
                . '. An administrator must allow re-enrollment first.');
        }
    }

    /**
     * @param array<string,mixed> $stored
     * @param array<string,mixed> $d
     */
    private static function identityConflict(array $stored, array $d): bool
    {
        if ($stored['machine_guid'] !== null && $d['machine_guid'] !== null && $stored['machine_guid'] !== $d['machine_guid']) {
            return true;
        }
        if ($stored['serial'] !== null && $d['serial'] !== null && strcasecmp((string) $stored['serial'], (string) $d['serial']) !== 0
            && ($stored['machine_guid'] === null || $d['machine_guid'] === null)) {
            return true;
        }

        return false;
    }

    /**
     * @param array<string,mixed> $d
     * @return array<string,mixed>|null
     */
    private function findReinstall(array $d, int $clientId): ?array
    {
        if ($d['machine_guid'] !== null) {
            $row = $this->sql->one('SELECT * FROM endpoint_agent_devices WHERE machine_guid = ? AND client_id = ? ORDER BY device_id LIMIT 1 FOR UPDATE', [$d['machine_guid'], $clientId]);
            if ($row !== null) {
                return $row;
            }
        }
        if ($d['serial'] !== null) {
            // Windows reinstalls generate a new MachineGuid but keep the BIOS serial; a different non-null guid on the stored row
            // is still the same box, since the serial matches.
            $row = $this->sql->one('SELECT * FROM endpoint_agent_devices WHERE serial = ? AND client_id = ? ORDER BY device_id LIMIT 1 FOR UPDATE', [$d['serial'], $clientId]);
            if ($row !== null) {
                return $row;
            }
        }

        return null;
    }

    /**
     * True when a device of ANOTHER client already carries this machine_guid or serial.
     *
     * @param array<string,mixed> $d
     */
    private function identityExistsElsewhere(array $d, int $clientId): bool
    {
        if ($d['machine_guid'] !== null
            && $this->sql->one('SELECT device_id FROM endpoint_agent_devices WHERE machine_guid = ? AND client_id <> ? LIMIT 1', [$d['machine_guid'], $clientId]) !== null) {
            return true;
        }

        return $d['serial'] !== null
            && $this->sql->one('SELECT device_id FROM endpoint_agent_devices WHERE serial = ? AND client_id <> ? LIMIT 1', [$d['serial'], $clientId]) !== null;
    }

    /**
     * @param array<string,mixed> $dev stored device row
     * @param array<string,mixed> $token enrollment token row
     */
    private static function sameClient(array $dev, array $token): bool
    {
        return (int) ($dev['client_id'] ?? 0) === (int) ($token['client_id'] ?? -1);
    }

    // ------------------------------------------------------------------ asset matching

    /**
     * @param array<string,mixed> $d validated device
     * @return array{asset_id:?int,status:string,reason:string,candidates:list<array<string,mixed>>}
     *         asset_id is set only for ONE unambiguous, in-scope, unowned strong match.
     */
    public function matchAsset(array $d, int $clientId): array
    {
        /** @var array<int,array{asset:array{asset_id:int,asset_name:string,client_id:int,serial:?string},by:list<string>}> $found */
        $found = [];
        if ($d['serial'] !== null) {
            foreach ($this->assets->findBySerial((string) $d['serial'], 10) as $a) {
                $found[$a['asset_id']]['asset'] = $a;
                $found[$a['asset_id']]['by'][] = 'serial';
            }
        }
        if ($d['macs'] !== []) {
            foreach ($this->assets->findByMacs($d['macs'], 20) as $a) {
                $found[$a['asset_id']]['asset'] = $a;
                $found[$a['asset_id']]['by'][] = 'mac';
            }
        }
        $cands = [];
        foreach ($found as $aid => $f) {
            $owner = $this->sql->one("SELECT device_id FROM endpoint_agent_devices WHERE asset_id = ? AND link_state = 'linked' AND revoked_at IS NULL AND retired_at IS NULL LIMIT 1", [$aid]);
            $cands[] = ['asset_id' => $aid, 'asset_name' => $f['asset']['asset_name'], 'client_id' => $f['asset']['client_id'],
                'serial' => $f['asset']['serial'], 'matched_by' => array_values(array_unique($f['by'])),
                'in_scope' => $f['asset']['client_id'] === $clientId, 'owned_by_device_id' => $owner !== null ? (int) $owner['device_id'] : null];
        }
        if ($cands !== []) {
            $inScope = array_values(array_filter($cands, static fn (array $c): bool => $c['in_scope']));
            if (count($cands) === 1 && $inScope !== [] && $inScope[0]['owned_by_device_id'] === null) {
                return ['asset_id' => $inScope[0]['asset_id'], 'status' => 'linked', 'reason' => 'matched_' . implode('_', $inScope[0]['matched_by']), 'candidates' => $cands];
            }
            if (count($cands) > 1) {
                return ['asset_id' => null, 'status' => 'ambiguous', 'reason' => 'ambiguous', 'candidates' => $cands];
            }
            if ($inScope === []) {
                return ['asset_id' => null, 'status' => 'pending_approval', 'reason' => 'scope_mismatch', 'candidates' => $cands];
            }

            return ['asset_id' => null, 'status' => 'ambiguous', 'reason' => 'asset_already_linked', 'candidates' => $cands];
        }
        // Hostname alone is a hint, never a link.
        $hints = [];
        foreach ($this->assets->findByHostname((string) $d['hostname'], 10) as $a) {
            $hints[] = ['asset_id' => $a['asset_id'], 'asset_name' => $a['asset_name'], 'client_id' => $a['client_id'], 'serial' => $a['serial'],
                'matched_by' => ['hostname'], 'in_scope' => $a['client_id'] === $clientId, 'owned_by_device_id' => null];
        }
        if ($hints !== []) {
            return ['asset_id' => null, 'status' => 'pending_approval', 'reason' => 'hostname_only', 'candidates' => $hints];
        }

        return ['asset_id' => null, 'status' => 'pending_approval', 'reason' => 'no_match', 'candidates' => []];
    }

    /** @param array<string,mixed> $d */
    private function createAsset(array $d, int $clientId, int $locationId, ?string $hint = null, ?string $detected = null): int
    {
        $detected = DeviceTypeClassifier::validLabel($detected) ? (string) $detected : DeviceTypeClassifier::classify(['os_version' => (string) $d['os_version']]);
        $typeKeys = ['asset_type_detected' => $detected];
        if (DeviceTypeClassifier::validLabel($hint)) {
            $typeKeys['asset_type_hint'] = (string) $hint;   // the installer's explicit choice; absent for "auto"
        }

        return $this->assets->createForDevice($typeKeys + [
            'hostname' => (string) $d['hostname'],
            'os_version' => (string) $d['os_version'],
            'manufacturer' => $d['manufacturer'] === null ? null : (string) $d['manufacturer'],
            'model' => $d['model'] === null ? null : (string) $d['model'],
            'serial' => $d['serial'] === null ? null : (string) $d['serial'],
        ], $clientId, $locationId);
    }

    // ------------------------------------------------------------------ admin decisions on pending devices

    /** The client an asset belongs to, or null when it does not exist (used to authorise a cross-client link before resolvePending() runs). */
    public function assetClientId(int $assetId): ?int
    {
        $row = $this->assets->find($assetId);

        return $row === null ? null : (int) $row['client_id'];
    }

    /**
     * @param string $action link | create_asset | reject
     * @return array{ok:bool,message:string,mesh_approved?:bool,mesh_note?:string} `mesh_approved` (additive) is true when the device's own Mesh node was approved together with it
     */
    public function resolvePending(int $deviceId, string $action, ?int $assetId, int $userId): array
    {
        $dev = $this->sql->one('SELECT * FROM endpoint_agent_devices WHERE device_id = ?', [$deviceId]);
        if ($dev === null || $dev['link_state'] !== 'pending_approval') {
            return ['ok' => false, 'message' => 'That device is not waiting for approval.'];
        }
        if ($action === 'reject') {
            $this->sql->run("UPDATE endpoint_agent_devices SET revoked_at = ?, revoked_reason = 'rejected at approval', link_state = 'rejected', token_hash = '' WHERE device_id = ?", [$this->sql->utcNow(), $deviceId]);
            $this->credentialEnded?->__invoke($deviceId);
            $this->audit->record('Rejected', "Pending device $deviceId rejected by user $userId", (int) $dev['client_id'], 0);
            $this->cache?->invalidate(RmmCache::GROUP_FLEET, true);

            return ['ok' => true, 'message' => 'Device rejected and its credential revoked.'];
        }
        // CORE-17: only an explicit link to the asset of the device this enrollment replaces retires that device (never create_asset, never another asset).
        $retire = $action === 'link' && $assetId !== null ? (new PendingReinstalls($this->sql))->replacedDeviceFor($dev, $assetId) : null;
        if ($action === 'create_asset') {
            $t = (new DeviceTypes($this->sql))->forDevice($dev);
            $asset = $this->createAsset([
                'hostname' => $dev['hostname'], 'os_version' => $dev['os_version'], 'manufacturer' => $dev['manufacturer'], 'model' => $dev['model'], 'serial' => $dev['serial'],
            ], (int) $dev['client_id'], (int) $dev['location_id'], $t['hint'], $t['detected']);
        } elseif ($action === 'link' && $assetId !== null && $assetId > 0) {
            $row = $this->assets->find($assetId);
            if ($row === null || $row['archived']) {
                return ['ok' => false, 'message' => 'That asset does not exist or is archived.'];
            }
            $owner = $this->sql->one("SELECT device_id FROM endpoint_agent_devices WHERE asset_id = ? AND link_state = 'linked' AND device_id <> ? AND device_id <> ? AND revoked_at IS NULL AND retired_at IS NULL", [$assetId, $deviceId, $retire === null ? 0 : (int) $retire['device_id']]);
            if ($owner !== null) {
                return ['ok' => false, 'message' => 'That asset already belongs to device ' . (int) $owner['device_id'] . '. Retire that device first.'];
            }
            $asset = $assetId;
            if ($row['client_id'] !== (int) $dev['client_id']) {
                // An explicit administrator choice may cross clients; the device follows the asset's client.
                // CR21: the site belongs to a client: keep it only when it is a site of the new client, else none (as DeviceService::transfer() sets both together)
                $loc = (int) ($dev['location_id'] ?? 0);
                $loc = $loc > 0 && $this->tenancy->locationInClient($loc, (int) $row['client_id']) ? $loc : 0;
                $this->sql->transaction(function () use ($row, $deviceId, $loc): void {
                    $this->sql->run('UPDATE endpoint_agent_devices SET client_id = ?, location_id = ? WHERE device_id = ?', [$row['client_id'], $loc, $deviceId]);
                    \RivetCore\Rmm\Device\DeviceService::moveCarriedRows($this->sql, $deviceId, (int) $row['client_id']);   // CORE-DS-68: the rows that carry the client follow, as in a transfer
                });
                if ($this->stores !== null) {
                    (new \RivetCore\Rmm\Store\ClientMoves($this->sql, $this->stores))->apply($deviceId, (int) $row['client_id']);   // the hot stores keep the client with each row
                }
            }
        } else {
            return ['ok' => false, 'message' => 'Unknown action.'];
        }
        // ONE transaction: the retire of the replaced device (credential, queued jobs, the other pending reinstalls) and the link of this one succeed or fail together.
        // The audit rows are written after the commit, so none can describe something that was rolled back.
        $notes = $this->sql->transaction(function () use ($asset, $deviceId, $userId, $retire, $dev): array {
            $notes = $retire === null ? [] : $this->retireReplacedDevice($retire, $dev, $userId);
            $this->sql->run("UPDATE endpoint_agent_devices SET asset_id = ?, link_state = 'linked', match_reason = ? WHERE device_id = ?", [$asset, 'approved_by_' . $userId, $deviceId]);
            if ($retire !== null) {
                $this->linker->drop((int) $retire['device_id']);
            }
            $this->linker->ensure($deviceId, $asset);

            return $notes;
        });
        foreach ($notes as [$what, $text, $client, $assetRef]) {
            $this->audit->record($what, $text, $client, $assetRef);
        }
        $this->audit->record('Approved', "Device $deviceId linked to asset $asset by user $userId ($action)", (int) $dev['client_id'], $asset);
        $this->cache?->invalidate(RmmCache::GROUP_FLEET, true);
        $mesh = [];
        if ($this->afterApprove !== null) {
            try {
                $r = ($this->afterApprove)($deviceId, $userId);
                if (is_array($r) && array_key_exists('mesh_approved', $r)) {
                    $mesh = ['mesh_approved' => (bool) $r['mesh_approved']] + (($r['mesh_note'] ?? '') !== '' ? ['mesh_note' => (string) $r['mesh_note']] : []);
                }
            } catch (\Throwable $e) {
                error_log('endpoint agent: after-approve hook failed: ' . get_class($e));
            }
        }

        return ['ok' => true, 'message' => 'Device linked to asset #' . $asset . '.' . (($mesh['mesh_approved'] ?? false) ? ' Its Mesh node was approved with it.' : '')] + $mesh;
    }

    /**
     * The database part of retiring the replaced device when its reinstall is approved. Runs inside the caller's transaction.
     *
     * @param array<string,mixed> $old the replaced (linked) device row
     * @param array<string,mixed> $new the pending row being linked
     * @return list<array{0:string,1:string,2:int,3:int}> audit rows to write once the transaction has committed
     */
    private function retireReplacedDevice(array $old, array $new, int $userId): array
    {
        $oldId = (int) $old['device_id'];
        $now = $this->sql->utcNow();
        $notes = [];
        $this->sql->run("UPDATE endpoint_agent_devices SET retired_at = ?, revoked_at = COALESCE(revoked_at, ?), revoked_reason = ?, token_hash = '' WHERE device_id = ?",
            [$now, $now, 'replaced by reinstalled device ' . (int) $new['device_id'], $oldId]);
        $this->sql->run("UPDATE endpoint_agent_jobs SET state = 'cancelled', reason = 'device_retired', finished_at = ? WHERE device_id = ? AND state = 'queued'", [$now, $oldId]);
        $this->credentialEnded?->__invoke($oldId);
        $notes[] = ['Device Retired', "Device $oldId retired by user $userId: replaced by reinstalled device {$new['device_id']}", (int) $old['client_id'], (int) $old['asset_id']];
        foreach ($this->sql->all("SELECT device_id FROM endpoint_agent_devices WHERE link_state = 'pending_approval' AND match_reason = 'reinstall_identity' AND revoked_at IS NULL
            AND device_id <> ? AND JSON_VALUE(match_candidates_json, '$[0].device_id') = ?", [(int) $new['device_id'], (string) $oldId]) as $other) {
            $this->sql->run("UPDATE endpoint_agent_devices SET revoked_at = ?, revoked_reason = ?, link_state = 'rejected', token_hash = '' WHERE device_id = ?",
                [$now, 'another reinstall of device ' . $oldId . ' was approved', (int) $other['device_id']]);
            $this->credentialEnded?->__invoke((int) $other['device_id']);
            $notes[] = ['Rejected', 'Pending reinstall ' . (int) $other['device_id'] . " of device $oldId rejected: reinstall {$new['device_id']} was approved by user $userId", (int) $old['client_id'], (int) $old['asset_id']];
        }

        return $notes;
    }
}
