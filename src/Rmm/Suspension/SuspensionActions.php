<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Suspension;

use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmAuthorizer;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Contracts\RmmTenancyInterface;
use RivetCore\Rmm\Device\DeviceRepository;
use RivetCore\Rmm\Exec\ExecAudit;
use RivetCore\Rmm\Tags\GroupService;
use RivetCore\Rmm\Technician\ActionResult;

/**
 * The only supported way to suspend and resume remote script execution (the emergency stop), and to read who suspended what. Enforcement is
 * {@see ExecutionGate}'s; this class decides who may, keeps tenants apart and writes the audit trail.
 *
 * WHO MAY. Suspending and resuming need the dedicated ability `rmm.exec.suspend` ({@see RmmAbility::EXEC_SUSPEND}; editions grant it to administrators), checked at
 * the client the scope belongs to. The fleet-wide scopes need more: a `group` (its devices can belong to any client) needs a caller whose access is not limited to
 * some clients, and the whole `instance` also needs `rmm.admin`. A client, site or device outside the caller's clients is the same 404 as one that does not exist,
 * to suspend, to resume and to read. Reading needs `rmm.device.view`: a caller limited to some clients sees the instance-wide suspensions and those of his clients,
 * never another client's and never a group's (a device's own state, {@see deviceState()}, lists every suspension that reaches that device).
 *
 * WHAT HAPPENS. A suspension cancels the script jobs still queued on every device it reaches (state `cancelled`, reason `execution_suspended`, counted on the record
 * and in the audit) and from then on no script job is created or delivered there (see {@see ExecutionGate} for what keeps working). Resuming lifts the record: new
 * runs, schedules (from their next slot) and approvals work again; cancelled jobs are not re-queued. One active suspension per scope; the history is kept.
 *
 * AUDIT. Every suspend, resume and attempt refused for a missing grant (403) writes a structured event of the execution audit trail through {@see ExecAudit} (event
 * types {@see EVENT_SUSPENDED}, {@see EVENT_RESUMED}, {@see EVENT_DENIED}; entity `rmm_exec_suspension`; metadata: scope type and id, client, reason, cancelled job
 * count, actor, plus the trail's shared keys) and a line through the edition's
 * {@see RmmAuditInterface}. A scope that does not exist or lies outside the caller's clients is a 404 that writes nothing (the same answer and the same absence of
 * side effects as every other action of the module, so neither the answer nor a write reveals another client's ids). A suspension is applied even when its audit cannot be written (stopping execution must never wait for the audit; the record itself names the
 * actor, time and reason); a resume is not: its audit is written first and a failure leaves the suspension in force (fail closed).
 *
 * @api
 */
final class SuspensionActions
{
    public const EVENT_SUSPENDED = ExecAudit::PREFIX . ExecAudit::EVENT_SUSPENDED;
    public const EVENT_RESUMED = ExecAudit::PREFIX . ExecAudit::EVENT_RESUMED;
    public const EVENT_DENIED = ExecAudit::PREFIX . ExecAudit::EVENT_SUSPENSION_DENIED;
    public const ENTITY = 'rmm_exec_suspension';

    private const INPUT_KEYS = ['scope_type', 'scope_id', 'client_id', 'reason'];

    public function __construct(
        private readonly SuspensionStore $store,
        private readonly ExecutionGate $gate,
        private readonly RmmAuthorizer $authz,
        private readonly RmmTenancyInterface $tenancy,
        private readonly DeviceRepository $devices,
        private readonly GroupService $groups,
        private readonly RmmAuditInterface $audit,
        private readonly ?ExecAudit $exec = null,
    ) {
    }

    /**
     * The role-level question an HTTP route asks BEFORE it reads a body (CORE-API-7): may this caller suspend or resume anything at all? A refusal is audited.
     *
     * @param string $operation `suspend` or `resume`
     */
    public function precheck(RmmPrincipal $who, string $operation): ?ActionResult
    {
        $why = $this->authz->check($who->userId, RmmAbility::EXEC_SUSPEND, 0);

        return $why === null ? null : $this->deny($who, $operation, null, 0, 0, $why, 403, 'forbidden');
    }

    /**
     * Suspend script execution on a scope.
     *
     * @param array<string,mixed> $in {scope_type: instance|client|site|group|device, scope_id (not for instance), client_id (sites only: the site's client), reason}
     */
    public function suspend(RmmPrincipal $who, array $in): ActionResult
    {
        if (($e = $this->precheck($who, 'suspend')) !== null) {
            return $e;
        }
        [$parsed, $bad] = $this->parse($in);
        if ($parsed === null) {
            return $bad ?? ActionResult::fail(422, 'invalid', 'Invalid request.');
        }
        ['scope_type' => $type, 'scope_id' => $scopeId, 'reason' => $reason] = $parsed;
        [$clientId, $asset, $refused] = $this->scopeAccess($who, 'suspend', $type, $scopeId, $parsed['client_id']);
        if ($refused !== null) {
            return $refused;
        }
        $id = $this->store->insert($type, $scopeId, $clientId, $reason, $who->userId);
        if ($id === null) {
            $cur = $this->store->activeFor($type, $scopeId);

            return ActionResult::fail(409, 'conflict', 'Script execution is already suspended for this ' . $type . ' (suspension #' . (int) ($cur['suspension_id'] ?? 0) . ').',
                ['suspension_id' => (int) ($cur['suspension_id'] ?? 0)]);
        }
        $cancelled = 0;
        $delivered = 0;
        try {
            $cancelled = $this->store->cancelQueued($type, $scopeId, $clientId, $this->gate->executionTypes());
            $this->store->setCancelledJobs($id, $cancelled);
            $delivered = $this->store->deliveredQueued($type, $scopeId, $clientId, $this->gate->executionTypes());
        } catch (\Throwable $e) {
            // the suspension stands: a queued script job left behind is cancelled when its device asks for work (JobService::offer)
            error_log('rmm execution suspension #' . $id . ': queued jobs not cancelled (' . get_class($e) . ')');
        }
        $scope = self::scopeText($type, $scopeId, $clientId);
        try {
            $this->audit->record('Execution Suspended', $this->label($who) . " suspended script execution for $scope (suspension #$id): " . self::short($reason)
                . "; $cancelled queued script job(s) cancelled" . ($delivered > 0 ? "; $delivered already delivered to an agent and may still run (they cannot be recalled)" : ''), $clientId, $asset);
        } catch (\Throwable $e) {
            error_log('rmm execution suspension #' . $id . ': audit line not written (' . get_class($e) . ')');
        }
        try {
            $this->exec?->log(ExecAudit::EVENT_SUSPENDED, $who->userId, $clientId, self::ENTITY, $id, "Script execution suspended for $scope",
                ['suspension_id' => $id, 'scope_type' => $type, 'scope_id' => $scopeId, 'client_id' => $clientId, 'reason' => $reason, 'cancelled_jobs' => $cancelled, 'delivered_jobs' => $delivered, 'actor_user_id' => $who->userId]
                + ($type === SuspensionStore::SCOPE_DEVICE ? ['device_id' => $scopeId] : []), false, 'suspend');
        } catch (\Throwable $e) {
            error_log('rmm execution suspension #' . $id . ': structured audit event not written (' . get_class($e) . ')');
        }

        return ActionResult::ok('Script execution suspended.', 201, 'suspended', ['suspension' => $this->store->find($id), 'cancelled_jobs' => $cancelled, 'delivered_jobs' => $delivered]);
    }

    /**
     * Lift an active suspension. The audit is written first; if it cannot be written nothing is lifted.
     *
     * @param array<string,mixed> $in {reason}
     */
    public function resume(RmmPrincipal $who, int $suspensionId, array $in): ActionResult
    {
        if (($e = $this->precheck($who, 'resume')) !== null) {
            return $e;
        }
        if (array_diff(array_keys($in), ['reason']) !== []) {
            return ActionResult::fail(422, 'invalid', 'Only a reason is accepted.');
        }
        $reason = self::reason($in['reason'] ?? null);
        if ($reason === null) {
            return ActionResult::fail(422, 'invalid', 'A reason of 1 to ' . SuspensionStore::REASON_MAX . ' characters is required.');
        }
        $s = $this->store->find($suspensionId);
        if ($s === null) {
            return ActionResult::fail(404, 'not_found', 'Suspension not found.');
        }
        [$clientId, $asset, $refused] = $this->recordAccess($who, 'resume', $s);
        if ($refused !== null) {
            return $refused;
        }
        if (!$s['active']) {
            return ActionResult::fail(409, 'conflict', 'This suspension was already lifted.');
        }
        $scope = self::scopeText((string) $s['scope_type'], (int) $s['scope_id'], $clientId);
        // Fail closed: no audit, no resume (neither write is caught).
        $this->audit->record('Execution Resumed', $this->label($who) . " lifted suspension #$suspensionId of script execution for $scope: " . self::short($reason), $clientId, $asset);
        $this->exec?->log(ExecAudit::EVENT_RESUMED, $who->userId, $clientId, self::ENTITY, $suspensionId, "Script execution resumed for $scope",
            ['suspension_id' => $suspensionId, 'scope_type' => $s['scope_type'], 'scope_id' => $s['scope_id'], 'client_id' => $clientId, 'reason' => $reason,
                'suspended_reason' => $s['reason'], 'suspended_by' => $s['created_by'], 'cancelled_jobs' => $s['cancelled_jobs'], 'actor_user_id' => $who->userId]
            + ($s['scope_type'] === SuspensionStore::SCOPE_DEVICE ? ['device_id' => (int) $s['scope_id']] : []), true, 'resume');
        if (!$this->store->lift($suspensionId, $who->userId, $reason)) {
            $this->audit->record('Execution Resume Failed', $this->label($who) . " could not lift suspension #$suspensionId: it was lifted by someone else first", $clientId, $asset);

            return ActionResult::fail(409, 'conflict', 'This suspension was already lifted.');
        }

        return ActionResult::ok('Script execution resumed.', 200, 'resumed', ['suspension' => $this->store->find($suspensionId)]);
    }

    /**
     * The suspensions the caller may see, newest first.
     *
     * @param array{include_lifted?:mixed,scope_type?:mixed} $filters
     */
    public function list(RmmPrincipal $who, array $filters = [], int $limit = 100, int $offset = 0): ActionResult
    {
        $why = $this->authz->check($who->userId, RmmAbility::DEVICE_VIEW, 0);
        if ($why !== null) {
            return ActionResult::fail(403, 'forbidden', $why);
        }
        $type = $filters['scope_type'] ?? null;
        if ($type !== null && $type !== '' && !in_array($type, SuspensionStore::SCOPES, true)) {
            return ActionResult::fail(422, 'invalid', 'scope_type must be one of ' . implode(', ', SuspensionStore::SCOPES) . '.');
        }
        $lifted = in_array($filters['include_lifted'] ?? null, [true, 1, '1', 'true'], true);
        $page = $this->store->page($this->authz->visibleClientIds($who->userId), $lifted, is_string($type) && $type !== '' ? $type : null, $limit, $offset);

        return ActionResult::ok('', 200, 'ok', ['data' => $page['items'], 'total' => $page['total']]);
    }

    /** One suspension, when the caller may see it (otherwise the same 404 as a missing one). */
    public function get(RmmPrincipal $who, int $suspensionId): ActionResult
    {
        $why = $this->authz->check($who->userId, RmmAbility::DEVICE_VIEW, 0);
        if ($why !== null) {
            return ActionResult::fail(403, 'forbidden', $why);
        }
        $s = $this->store->find($suspensionId);
        if ($s === null || !$this->visible($who->userId, $s)) {
            return ActionResult::fail(404, 'not_found', 'Suspension not found.');
        }

        return ActionResult::ok('', 200, 'ok', ['suspension' => $s]);
    }

    /**
     * Whether script execution is suspended for one device, and by which suspensions (every scope that reaches it, including a group). The device must be one the
     * caller may view. When the state cannot be read the answer is `suspended: true` with `unreadable: true` (that is what enforcement does).
     */
    public function deviceState(RmmPrincipal $who, int $deviceId): ActionResult
    {
        $why = $this->authz->check($who->userId, RmmAbility::DEVICE_VIEW, 0);
        if ($why !== null) {
            return ActionResult::fail(403, 'forbidden', $why);
        }
        $dev = $this->devices->find($deviceId);
        if ($dev === null || $this->authz->check($who->userId, RmmAbility::DEVICE_VIEW, (int) $dev['client_id']) !== null) {
            return ActionResult::fail(404, 'not_found', 'Device not found.');
        }
        try {
            $all = $this->store->forDevice($dev);
        } catch (\Throwable) {
            return ActionResult::ok('', 200, 'ok', ['device_id' => $deviceId, 'suspended' => true, 'unreadable' => true, 'suspensions' => [], 'job_types' => $this->gate->executionTypes()]);
        }

        return ActionResult::ok('', 200, 'ok', ['device_id' => $deviceId, 'suspended' => $all !== [], 'unreadable' => false, 'suspensions' => $all, 'job_types' => $this->gate->executionTypes()]);
    }

    // ------------------------------------------------------------------ helpers

    /**
     * @param array<string,mixed> $in
     * @return array{0:?array{scope_type:string,scope_id:int,client_id:int,reason:string},1:?ActionResult}
     */
    private function parse(array $in): array
    {
        if (array_diff(array_keys($in), self::INPUT_KEYS) !== []) {
            return [null, ActionResult::fail(422, 'invalid', 'Only scope_type, scope_id, client_id and reason are accepted.')];
        }
        $type = $in['scope_type'] ?? null;
        if (!is_string($type) || !in_array($type, SuspensionStore::SCOPES, true)) {
            return [null, ActionResult::fail(422, 'invalid', 'scope_type must be one of ' . implode(', ', SuspensionStore::SCOPES) . '.')];
        }
        $scopeId = self::positive($in['scope_id'] ?? null);
        if ($type === SuspensionStore::SCOPE_INSTANCE) {
            if (array_key_exists('scope_id', $in) && $in['scope_id'] !== null && $in['scope_id'] !== 0 && $in['scope_id'] !== '0') {
                return [null, ActionResult::fail(422, 'invalid', 'An instance suspension has no scope_id.')];
            }
            $scopeId = 0;
        } elseif ($scopeId === null) {
            return [null, ActionResult::fail(422, 'invalid', 'scope_id must be a positive id.')];
        }
        $clientId = 0;
        if ($type === SuspensionStore::SCOPE_SITE) {
            $clientId = self::positive($in['client_id'] ?? null) ?? 0;
            if ($clientId === 0) {
                return [null, ActionResult::fail(422, 'invalid', 'A site suspension needs the client_id of the site.')];
            }
        } elseif (array_key_exists('client_id', $in)) {
            return [null, ActionResult::fail(422, 'invalid', 'client_id is only used with a site.')];
        }
        $reason = self::reason($in['reason'] ?? null);
        if ($reason === null) {
            return [null, ActionResult::fail(422, 'invalid', 'A reason of 1 to ' . SuspensionStore::REASON_MAX . ' characters is required.')];
        }

        return [['scope_type' => $type, 'scope_id' => $scopeId, 'client_id' => $clientId, 'reason' => $reason], null];
    }

    /**
     * May the caller act on this scope? Returns [the scope's client (0 for fleet-wide), an asset id for the audit line, the refusal or null].
     *
     * @return array{0:int,1:int,2:?ActionResult}
     */
    private function scopeAccess(RmmPrincipal $who, string $operation, string $type, int $scopeId, int $siteClient): array
    {
        $uid = $who->userId;
        $visible = $this->authz->visibleClientIds($uid);
        switch ($type) {
            case SuspensionStore::SCOPE_INSTANCE:
                if (($why = $this->authz->check($uid, RmmAbility::ADMIN, 0)) !== null) {
                    return [0, 0, $this->deny($who, $operation, $type, 0, 0, 'Suspending or resuming the whole instance needs an administrator. ' . $why, 403, 'forbidden')];
                }
                if ($visible !== null) {
                    return [0, 0, $this->deny($who, $operation, $type, 0, 0, 'Suspending or resuming the whole instance needs an administrator whose access is not limited to some clients.', 403, 'forbidden')];
                }

                return [0, 0, null];
            case SuspensionStore::SCOPE_GROUP:
                if ($visible !== null) {
                    return [0, 0, $this->deny($who, $operation, $type, $scopeId, 0, 'A group can contain devices of every client; ask an administrator whose access is not limited to some clients.', 403, 'forbidden')];
                }
                if ($this->groups->find($scopeId) === null) {
                    return [0, 0, ActionResult::fail(404, 'not_found', 'Group not found.')];
                }

                return [0, 0, null];
            case SuspensionStore::SCOPE_CLIENT:
                $client = $scopeId;
                $exists = $this->tenancy->clientName($client) !== null;
                $asset = 0;
                break;
            case SuspensionStore::SCOPE_SITE:
                $client = $siteClient;
                $exists = $this->tenancy->clientName($client) !== null && $this->tenancy->locationInClient($scopeId, $client);
                $asset = 0;
                break;
            default:
                $dev = $this->devices->find($scopeId);
                $client = $dev === null ? 0 : (int) $dev['client_id'];
                $exists = $dev !== null;
                $asset = $dev === null ? 0 : (int) ($dev['asset_id'] ?? 0);
                break;
        }
        $label = ['client' => 'Client', 'site' => 'Site', 'device' => 'Device'][$type];
        if (!$exists || !$this->authz->clientOk($uid, $client)) {
            // out of scope looks exactly like missing, and like every other action it leaves no trace (no existence oracle, no write; tenant matrix)
            return [0, 0, ActionResult::fail(404, 'not_found', "$label not found.")];
        }
        if (($why = $this->authz->check($uid, RmmAbility::EXEC_SUSPEND, $client)) !== null) {
            return [0, 0, $this->deny($who, $operation, $type, $scopeId, $client, $why, 403, 'forbidden')];
        }

        return [$client, $asset, null];
    }

    /**
     * {@see scopeAccess()} for an existing record: its stored client, and for a device also the client it belongs to now (a device moved since it was suspended).
     *
     * @param array<string,mixed> $s
     * @return array{0:int,1:int,2:?ActionResult}
     */
    private function recordAccess(RmmPrincipal $who, string $operation, array $s): array
    {
        $type = (string) $s['scope_type'];
        $scopeId = (int) $s['scope_id'];
        if (in_array($type, SuspensionStore::FLEET_WIDE, true)) {
            if ($type === SuspensionStore::SCOPE_GROUP && $this->authz->visibleClientIds($who->userId) !== null) {
                return [0, 0, ActionResult::fail(404, 'not_found', 'Suspension not found.')];   // a group's suspension is not shown to a caller limited to some clients
            }
            [, , $refused] = $type === SuspensionStore::SCOPE_INSTANCE ? $this->scopeAccess($who, $operation, $type, 0, 0) : [0, 0, null];

            return [0, 0, $refused];
        }
        $client = (int) $s['client_id'];
        $asset = 0;
        $clients = [$client];
        if ($type === SuspensionStore::SCOPE_DEVICE && ($dev = $this->devices->find($scopeId)) !== null) {
            $clients[] = (int) $dev['client_id'];
            $asset = (int) ($dev['asset_id'] ?? 0);
        }
        foreach (array_unique($clients) as $c) {
            if (!$this->authz->clientOk($who->userId, $c)) {
                return [0, 0, ActionResult::fail(404, 'not_found', 'Suspension not found.')];
            }
            if (($why = $this->authz->check($who->userId, RmmAbility::EXEC_SUSPEND, $c)) !== null) {
                return [0, 0, $this->deny($who, $operation, $type, $scopeId, $c, $why, 403, 'forbidden')];
            }
        }

        // A suspension an unrestricted administrator placed is not lifted by a caller limited to some clients (who could be the very account the suspension
        // contains). The creator's scope is read now, not at suspend time: nothing is stored.
        if ($operation === 'resume' && $this->authz->visibleClientIds($who->userId) !== null && ((int) $s['created_by'] <= 0 || $this->authz->visibleClientIds((int) $s['created_by']) === null)) {   // a system or unknown creator counts as unrestricted
            return [0, 0, $this->deny($who, $operation, $type, $scopeId, $client, 'This suspension was placed by an administrator whose access is not limited to some clients; only such an administrator can lift it.', 403, 'forbidden')];
        }

        return [$client, $asset, null];
    }

    /** @param array<string,mixed> $s */
    private function visible(int $userId, array $s): bool
    {
        $visible = $this->authz->visibleClientIds($userId);
        if ($visible === null || $s['scope_type'] === SuspensionStore::SCOPE_INSTANCE) {
            return true;
        }

        return $s['scope_type'] !== SuspensionStore::SCOPE_GROUP && in_array((int) $s['client_id'], $visible, true);
    }

    /** Audit a refused suspend or resume (free text and structured, best effort) and return the refusal. */
    private function deny(RmmPrincipal $who, string $operation, ?string $type, int $scopeId, int $clientId, string $why, int $http, string $code, ?string $message = null): ActionResult
    {
        $scope = $type === null ? 'any scope' : self::scopeText($type, $scopeId, $clientId);
        try {
            $this->audit->record('Execution Suspension Denied', $this->label($who) . " was refused to $operation script execution for $scope: $why", $clientId, 0);
        } catch (\Throwable $e) {
            error_log('rmm execution suspension: denial audit line not written (' . get_class($e) . ')');
        }
        $this->exec?->log(ExecAudit::EVENT_SUSPENSION_DENIED, $who->userId, $clientId, self::ENTITY, null, "Refused to $operation script execution for $scope",
            ['operation' => $operation, 'scope_type' => $type, 'scope_id' => $scopeId, 'client_id' => $clientId, 'why' => $why, 'actor_user_id' => $who->userId], false, 'denied');

        return ActionResult::fail($http, $code, $message ?? $why);
    }

    private static function scopeText(string $type, int $scopeId, int $clientId): string
    {
        return match ($type) {
            SuspensionStore::SCOPE_INSTANCE => 'the whole instance',
            SuspensionStore::SCOPE_SITE => "site $scopeId of client $clientId",
            default => "$type $scopeId",
        };
    }

    private static function positive(mixed $v): ?int
    {
        if (is_int($v) && $v > 0) {
            return $v;
        }
        if (is_string($v) && preg_match('/^[1-9][0-9]{0,9}$/D', $v) === 1 && (int) $v <= 2147483647) {
            return (int) $v;
        }

        return null;
    }

    /** A reason: a string, control characters folded to spaces, trimmed, 1 to REASON_MAX characters. */
    private static function reason(mixed $v): ?string
    {
        if (!is_string($v) || !mb_check_encoding($v, 'UTF-8')) {
            return null;
        }
        $r = trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $v));

        return $r === '' || mb_strlen($r) > SuspensionStore::REASON_MAX ? null : $r;
    }

    private static function short(string $reason): string
    {
        return mb_strlen($reason) > 200 ? mb_substr($reason, 0, 200) . '...' : $reason;
    }

    private function label(RmmPrincipal $who): string
    {
        $n = trim((string) preg_replace('/[^\p{L}\p{N} ._@-]/u', '', $who->userName));

        return 'user ' . $who->userId . ' (' . ($n === '' ? 'unnamed' : mb_substr($n, 0, 60)) . ')';
    }
}
