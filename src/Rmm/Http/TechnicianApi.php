<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Http;

use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmAuthorizer;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Read\RmmReadModel;
use RivetCore\Rmm\Technician\ActionResult;
use RivetCore\Rmm\Technician\FieldActions;
use RivetCore\Rmm\Technician\InventoryActions;
use RivetCore\Rmm\Technician\PolicyActions;
use RivetCore\Rmm\Technician\ScriptActions;
use RivetCore\Rmm\Technician\TechnicianActions;

/**
 * The technician REST API of the endpoint agent (`/api/v1/endpoint_devices`), framework-neutral. The edition authenticates the caller
 * (a user API token; the legacy shared key must be refused BEFORE this is called) and passes the {@see RmmPrincipal}; everything else,
 * including every authorization decision, is made here on every call by {@see RmmAuthorizer}.
 *
 *   GET  endpoint_devices                      list devices in the caller's clients (filters: status, limit, offset)
 *   GET  endpoint_devices/{id}                 device detail, checks, recent jobs
 *   GET  endpoint_devices/{id}/jobs            job history (output only with the run-saved grant)
 *   POST endpoint_devices/{id}/jobs            {type: powershell|reboot|collect, script|script_id, params, timeout_s, destructive, confirm, execution_context?, user_session?}
 *   POST endpoint_devices/{id}/jobs/{job}/cancel
 *   POST endpoint_devices/{id}/agent_update_push  {version} (manage): offer one active hosted agent release to this device whatever its ring and rollout; clears its failure mark for it
 *   GET  endpoint_devices/{id}/agent_update    why this device is or is not offered an agent update (reason, message, rollout bucket, a verdict per release)
 *   POST endpoint_devices/{id}/remote          {force?} -> {url, session_id}
 *   POST endpoint_devices/{id}/remote          {console: true, console_kind?, view?, force?} -> {url, session_id, console: {url, fallback_url}} (only with the remote_console switch on and console_public_url set; otherwise the plain result or 409 not_configured)
 *
 * Phase 1 additions (all additive; the routes above are unchanged, and the list also accepts the filters tag, group, software and
 * location_id):
 *   GET    endpoint_devices/{id}/software                     installed software (q, limit, offset, include_removed=1) + the report state
 *   GET    endpoint_devices/{id}/software/history             install / upgrade / downgrade / removal log (name, limit, offset)
 *   POST   endpoint_devices/{id}/software/refresh             ask for a full list at the next check-in (202)
 *   GET    endpoint_devices/{id}/tags                         the device's tags and groups
 *   POST   endpoint_devices/{id}/tags                         {tag: name|id} (manage)
 *   DELETE endpoint_devices/{id}/tags/{tag_id}                (manage)
 *   GET    endpoint_devices/{id}/checks/{key}/history         per-check trend (hours)
 *   GET    endpoint_devices/{id}/live                         the polling document (ETag / If-None-Match, 304 when unchanged)
 *   GET    endpoint_devices/{id}/network                      current network rate against the peak of the last hours (hours)
 *   GET    endpoint_devices/tags | POST tags | PATCH,DELETE tags/{id}
 *   GET    endpoint_devices/groups | POST groups | GET,PATCH,DELETE groups/{id} | POST groups/{id}/devices | DELETE groups/{id}/devices/{device_id}
 *          | PUT groups/{id}/tags
 *   GET    endpoint_devices/software (q, limit, offset)       software across the fleet, with device and version counts
 *   GET    endpoint_devices/software/outdated                 name, min_version: devices running an older version
 *
 * Phase 2 additions (all additive; `POST endpoint_devices/{id}/jobs` also takes `library_script_id` + `script_version` + `params`, and answers 202 with
 * an `approval_id` when the run needs a second person):
 *   GET    endpoint_devices/{id}/policy                       the device's effective policy and where each setting came from
 *   GET    endpoint_devices/{id}/fields                       the custom fields that apply to the device, with values (secrets masked)
 *   PUT    endpoint_devices/{id}/fields/{field_id}            {value} (a device-scoped field; null clears it)
 *   GET    endpoint_devices/policies | POST policies | GET,PATCH,PUT,DELETE policies/{id} | GET policies/{id}/versions
 *          | POST policies/{id}/assignments | DELETE policies/{id}/assignments/{assignment_id}
 *   GET    endpoint_devices/scripts (q, language, tag, include_retired) | POST scripts | GET,PATCH,PUT,DELETE scripts/{id} (DELETE retires; ?body=1 adds the text)
 *          | POST scripts/{id}/restore | POST scripts/{id}/resign | GET scripts/{id}/versions | GET scripts/{id}/versions/{version} | GET scripts/{id}/runs
 *   POST   endpoint_devices/runs                              {library_script_id, script_version?, target:{type,id}, params?, timeout_s?, confirm?, include_other_rmm?}: run on a target
 *   POST   endpoint_devices/runs/preview                      {target:{type,id}, library_script_id?, include_other_rmm?}: the counts of that run, nothing is queued
 *   GET    endpoint_devices/approvals (state, kind) | GET approvals/{id} | POST approvals/{id}/approve | POST approvals/{id}/reject | POST approvals/{id}/cancel
 *   GET    endpoint_devices/schedules | POST schedules | GET,PATCH,PUT,DELETE schedules/{id} | GET schedules/{id}/history (device_id, limit, offset)
 *   GET    endpoint_devices/fields (scope) | POST fields | PATCH,PUT,DELETE fields/{id} | GET fields/{id}/values/{scope_id}... | PUT fields/{id}/values/{scope_id} {value, client_id?}
 *
 * Starter pack (administrators; routed to {@see StarterApi}, which lists them): GET endpoint_devices/starter/catalog, POST starter/plan, POST starter/install,
 * POST starter/uninstall.
 *
 * 1.0.0 execution contexts (docs/rmm/EXECUTION_CONTEXTS.md): `POST {id}/jobs`, `POST runs` and the schedule bodies take `execution_context` (system,
 * restricted, current_user) and `user_session`; a script run that needs approvals answers 202 `pending_approval` with its `chain`, a free-form or
 * edition-saved one as an `adhoc` request whose frozen text `GET approvals/{id}` shows (`request`) to approvers; `POST approvals/{id}/approve` may answer
 * 200 `pending_approval` with `next_stage` when a later stage is still missing. Administrators:
 *   GET    endpoint_devices/exec_policy                       the approval policy of the contexts (instance default, self-approval switch, client rows)
 *   PUT    endpoint_devices/exec_policy                       {client_id?, restricted_approval?, current_user_approval?, allow_admin_self_approval?} (audited)
 *
 * Phase 6 and 8 additions (service and process managers, file transfer, the Mesh terminal and files views, collected logs and log rules) are routed to
 * {@see RemoteApi}, which lists them; `POST endpoint_devices/{id}/remote` also takes `view` (desktop, terminal or files).
 *
 * Phase 4 additions (patch scan results, approvals, install, compliance, patch policies, rings and rules) are routed to {@see PatchApi}, which lists them.
 *
 * Phase 3 additions (alerts, maintenance windows, escalation policies, device parents, thresholds, the check type catalog) are routed to
 * {@see AlertingApi}, which lists them.
 *
 * Execution hardening: the emergency suspension of script execution (`endpoint_devices/suspensions`, `endpoint_devices/{id}/suspension`) is routed to
 * {@see SuspensionApi}, which lists them. A job or run refused because script execution is suspended answers 409 `suspended` with its `suspension_id`. The
 * execution audit trail (`GET endpoint_devices/exec_audit`, `rmm.audit.read` or `rmm.admin`, filters and paging) is routed to {@see ExecAuditApi}.
 *
 * Responses are `{"error": "...", "code": "..."}` for errors, with the status codes of {@see ActionResult}. A device outside the caller's
 * clients is the same 404 as a missing one; a role that cannot view devices at all is a 403. A response carries no CORS headers and no
 * cache headers: those are the edition front controller's (the transcripts pin this).
 *
 * @api
 */
final class TechnicianApi
{
    /** Largest request body (a script is at most 100 KiB; JSON escaping can inflate it). */
    public const MAX_BODY = 1048576;

    /**
     * CORE-API-7 (red team 2026-11-21): write routes whose handler reads and validates the body before the action checks the ability, so a caller without
     * the ability got 400 or 422 (learning field names and body validity) instead of 403. The ability each action itself requires (any one of the list) is
     * asked here BEFORE the body is read: role-level (client 0) for a fleet route, at the device's client for a route under a device (the device is already
     * inside the caller's clients, else 404 as before). A caller the action would accept always passes, so no status code changes for an authorized caller;
     * the action still runs its own complete check. Path pattern: '#' is a number; a leading '#' is the device id.
     *
     * @var list<array{0:list<string>,1:list<string>,2:list<string>}>
     */
    private const WRITE_PRECHECK = [
        [['changes', 'settings'], ['PUT', 'PATCH', 'POST'], [RmmAbility::ADMIN, RmmAbility::CHANGE_MANAGE]],
        [['changes', 'rules', 'recommended'], ['POST'], [RmmAbility::CHANGE_MANAGE]],
        [['software_params', '#'], ['PUT', 'POST', 'DELETE'], [RmmAbility::SOFTWARE_MANAGE]],
        [['software_packages', '#', 'versions', '#'], ['PUT', 'PATCH'], [RmmAbility::SOFTWARE_MANAGE]],
        [['mesh', 'approve'], ['POST'], [RmmAbility::DEVICE_MANAGE]],
        [['hypervisor', 'vms', '#'], ['PUT', 'PATCH'], [RmmAbility::HYPERVISOR_MANAGE]],
        [['hypervisor', 'settings'], ['PUT', 'PATCH', 'POST'], [RmmAbility::ADMIN, RmmAbility::HYPERVISOR_MANAGE]],
        [['patches', 'approve'], ['POST'], [RmmAbility::PATCH_MANAGE]],
        [['patches', 'decline'], ['POST'], [RmmAbility::PATCH_MANAGE]],
        [['#', 'parent'], ['PUT', 'POST'], [RmmAbility::ALERT_MANAGE]],
        [['#', 'mesh', 'install'], ['POST'], [RmmAbility::REMOTE_MANAGE]],
        [['#', 'mesh', 'uninstall'], ['POST'], [RmmAbility::REMOTE_MANAGE]],
        [['#', 'tags'], ['POST'], [RmmAbility::DEVICE_MANAGE]],
        [['#', 'agent_update_push'], ['POST'], [RmmAbility::DEVICE_MANAGE]],
        [['#', 'hypervisor'], ['PUT', 'PATCH'], [RmmAbility::HYPERVISOR_MANAGE]],
        [['exec_policy'], ['PUT', 'PATCH', 'POST'], [RmmAbility::ADMIN]],
    ];

    public function __construct(
        private readonly RmmAuthorizer $authz,
        private readonly TechnicianActions $actions,
        private readonly RmmReadModel $read,
        private readonly ?InventoryActions $inventory = null,
        private readonly ?PolicyActions $policies = null,
        private readonly ?ScriptActions $scripts = null,
        private readonly ?FieldActions $fields = null,
        private readonly ?AlertingApi $alerting = null,
        private readonly ?RemoteApi $remoteApi = null,
        private readonly ?StarterApi $starterApi = null,
        private readonly ?PatchApi $patchApi = null,
        private readonly ?DeployApi $deployApi = null,
        private readonly ?ChangeApi $changeApi = null,
        private readonly ?AutoInstallApi $autoInstallApi = null,
        private readonly ?HypervisorApi $hypervisorApi = null,
        private readonly ?\RivetCore\Rmm\Exec\ExecPolicySettingsService $execPolicy = null,
        private readonly ?SuspensionApi $suspensionApi = null,
        private readonly ?ExecAuditApi $execAuditApi = null,
        private readonly ?VulnApi $vulnApi = null,
        private readonly ?SecurityApi $securityApi = null,
        private readonly ?SecurityIntegrationApi $securityIntegrationApi = null,
        private readonly ?SecurityConfigApi $securityConfigApi = null,
        private readonly ?AppDevicesApi $appDevicesApi = null,
    ) {
    }

    public function handle(RmmRequest $req, ?RmmPrincipal $who): RmmResponse
    {
        try {
            return $this->route($req, $who);
        } catch (\Throwable $e) {
            error_log('endpoint agent technician api: ' . get_class($e) . ': ' . $e->getMessage());

            return self::json(500, ['error' => 'Internal error.', 'code' => 'internal']);
        }
    }

    private function route(RmmRequest $req, ?RmmPrincipal $who): RmmResponse
    {
        if ($who === null || $who->userId <= 0) {
            return self::json(401, ['error' => 'Unauthorized']);
        }
        if (!$this->authz->moduleEnabled()) {
            return self::json(404, ['error' => 'The endpoint agent is not enabled.', 'code' => 'disabled']);
        }
        $uid = $who->userId;
        $method = strtoupper($req->method);
        $seg = $req->pathSegments;
        $id = isset($seg[0]) && ctype_digit($seg[0]) ? (int) $seg[0] : null;
        $what = $seg[1] ?? null;
        $job = $seg[2] ?? null;
        $op = $seg[3] ?? null;

        if ($id === null) {
            if (($pre = $this->writePrecheck($uid, $method, $seg, 0)) !== null) {
                return $pre;
            }
            if ($seg !== [] && $this->alerting !== null && in_array($seg[0], AlertingApi::FLEET, true)) {
                return $this->alerting->fleet($req, $who, $seg);
            }
            if ($seg !== [] && $this->remoteApi !== null && (in_array($seg[0], RemoteApi::FLEET, true) || in_array($seg[0], RemoteApi::MESH, true) || in_array($seg[0], RemoteApi::STORAGE, true))) {
                return $this->remoteApi->fleet($req, $who, $seg);
            }
            if ($seg !== [] && $this->patchApi !== null && in_array($seg[0], PatchApi::FLEET, true)) {
                return $this->patchApi->fleet($req, $who, $seg);
            }
            if ($seg !== [] && $this->deployApi !== null && in_array($seg[0], DeployApi::FLEET, true)) {
                return $this->deployApi->fleet($req, $who, $seg);
            }
            if ($seg !== [] && $this->autoInstallApi !== null && in_array($seg[0], AutoInstallApi::FLEET, true)) {
                return $this->autoInstallApi->fleet($req, $who, $seg);
            }
            if ($seg !== [] && $this->changeApi !== null && in_array($seg[0], ChangeApi::FLEET, true)) {
                return $this->changeApi->fleet($req, $who, $seg);
            }
            if ($seg !== [] && $this->hypervisorApi !== null && in_array($seg[0], HypervisorApi::FLEET, true)) {
                return $this->hypervisorApi->fleet($req, $who, $seg);
            }
            if ($seg !== [] && $this->vulnApi !== null && in_array($seg[0], VulnApi::FLEET, true)) {
                return $this->vulnApi->fleet($req, $who, $seg);
            }
            if ($seg !== [] && $this->appDevicesApi !== null && in_array($seg[0], AppDevicesApi::FLEET, true)) {
                return $this->appDevicesApi->fleet($req, $who, $seg);
            }
            if ($seg !== [] && $this->securityApi !== null && in_array($seg[0], SecurityApi::FLEET, true)) {
                return $this->securityApi->fleet($req, $who, $seg);
            }
            if ($seg !== [] && $this->securityIntegrationApi !== null && (in_array($seg[0], SecurityIntegrationApi::FLEET, true) || in_array($seg[0], SecurityIntegrationApi::APPS, true))) {
                return $this->securityIntegrationApi->fleet($req, $who, $seg);
            }
            if ($seg !== [] && $this->securityConfigApi !== null && in_array($seg[0], SecurityConfigApi::FLEET, true)) {
                return $this->securityConfigApi->fleet($req, $who, $seg);
            }
            if ($seg !== [] && $this->suspensionApi !== null && in_array($seg[0], SuspensionApi::FLEET, true)) {
                return $this->suspensionApi->fleet($req, $who, $seg);
            }
            if ($seg !== [] && $this->execAuditApi !== null && in_array($seg[0], ExecAuditApi::FLEET, true)) {
                return $this->execAuditApi->fleet($req, $who, $seg);
            }
            if ($seg !== [] && $this->starterApi !== null && in_array($seg[0], StarterApi::FLEET, true)) {
                return $this->starterApi->fleet($req, $who, $seg);
            }
            if ($seg !== [] && in_array($seg[0], ['policies', 'scripts', 'runs', 'approvals', 'schedules', 'fields'], true) && $this->read->automation() !== null) {
                return $this->automationRoute($req, $who, $method, $seg);
            }
            if ($seg !== [] && $seg[0] === 'exec_policy' && $this->execPolicy !== null) {
                // 1.0.0: the approval policy of the execution contexts (administrators).
                if (isset($seg[1])) {
                    return self::notFound();
                }
                if ($method === 'GET') {
                    return self::action($this->execPolicy->get($who), static fn (ActionResult $r): array => ['policy' => $r->data['policy'] ?? null]);
                }
                if ($method !== 'PUT' && $method !== 'PATCH') {
                    return self::json(405, ['error' => 'Method not allowed', 'code' => 'method_not_allowed']);
                }
                [$in, $bad] = $this->jsonBody($req);
                if ($bad !== null) {
                    return $bad;
                }
                $client = $in['client_id'] ?? 0;
                $mode = static fn (mixed $v): ?string => is_string($v) ? $v : null;
                $self = $in['allow_admin_self_approval'] ?? null;
                $enforce = $in['exec_approval_enforcement'] ?? null;
                if (!is_int($client) || ($self !== null && !is_bool($self)) || ($enforce !== null && !is_bool($enforce))) {
                    return self::json(422, ['error' => 'client_id is a number, allow_admin_self_approval and exec_approval_enforcement true or false.', 'code' => 'invalid']);
                }

                $keep = array_keys(array_filter(['restricted' => !array_key_exists('restricted_approval', $in), 'current_user' => !array_key_exists('current_user_approval', $in)]));

                return self::action($this->execPolicy->set($who, $client, $mode($in['restricted_approval'] ?? null), $mode($in['current_user_approval'] ?? null), $self, $enforce, $keep),
                    static fn (ActionResult $r): array => ['client_id' => $r->data['client_id'] ?? null, 'old' => $r->data['old'] ?? null, 'new' => $r->data['new'] ?? null]);
            }
            if ($seg !== [] && $this->inventory !== null && in_array($seg[0], ['tags', 'groups', 'software'], true)) {
                return $this->fleetRoute($req, $who, $method, $seg);
            }
            if ($method !== 'GET' || $seg !== []) {
                return self::notFound();
            }
            $denied = $this->authz->check($uid, RmmAbility::DEVICE_VIEW, 0);
            if ($denied !== null) {
                return self::json(403, ['error' => $denied, 'code' => 'forbidden']);
            }
            $limit = max(1, min(200, (int) ($req->query['limit'] ?? 50)));
            $offset = max(0, (int) ($req->query['offset'] ?? 0));
            $filters = isset($req->query['status']) && $req->query['status'] !== '' ? ['status' => $req->query['status']] : [];
            foreach (['tag', 'group', 'software', 'location_id'] as $f) {
                if (isset($req->query[$f]) && $req->query[$f] !== '') {
                    $filters[$f] = in_array($f, ['group', 'location_id'], true) ? (int) $req->query[$f] : $req->query[$f];
                }
            }
            $list = $this->read->listDevices($filters, $this->authz->visibleClientIds($uid), $limit, $offset, false);

            return self::json(200, ['data' => $list['items'], 'total' => $list['total']]);
        }

        $denied = $this->authz->check($uid, RmmAbility::DEVICE_VIEW, 0);
        if ($denied !== null) {
            return self::json(403, ['error' => $denied, 'code' => 'forbidden']);
        }
        $dev = $this->actions->visibleDevice($uid, $id);
        if ($dev === null) {
            return self::json(404, ['error' => 'Device not found.', 'code' => 'not_found']);
        }
        if (($pre = $this->writePrecheck($uid, $method, $seg, (int) $dev['client_id'])) !== null) {
            return $pre;
        }
        $canSeeOutput = $this->authz->allowed($uid, RmmAbility::JOB_RUN_SAVED, (int) $dev['client_id']);

        if ($what === null) {
            if ($method !== 'GET') {
                return self::json(405, ['error' => 'Method not allowed', 'code' => 'method_not_allowed']);
            }

            return self::json(200, $this->read->detail($dev, $canSeeOutput));
        }

        if ($what === 'jobs') {
            if ($job === null && $method === 'GET') {
                return self::json(200, ['data' => $this->read->jobs($id, (int) ($req->query['limit'] ?? 50), $canSeeOutput)]);
            }
            if ($job === null && $method === 'POST') {
                [$in, $bad] = $this->jsonBody($req);
                if ($bad !== null) {
                    return $bad;
                }
                $r = $this->actions->submitJob($who, $id, $in);
                if ($r->ok && $r->code === 'pending_approval') {
                    return self::json(202, ['state' => 'pending_approval', 'approval_id' => $r->data['approval_id'] ?? null]);
                }

                return $r->ok ? self::json(201, ['job_id' => $r->data['job_id'] ?? null, 'state' => 'queued']) : self::failure($r);
            }
            if ($job !== null && $op === 'cancel' && $method === 'POST') {
                $r = $this->actions->cancelJob($who, $id, $job);

                return $r->ok ? self::json(200, ['ok' => true]) : self::failure($r);
            }

            return self::notFound();
        }

        if ($what === 'agent_update' && $job === null && $method === 'GET') {
            $r = $this->actions->explainAgentUpdate($who, $id);

            return $r->ok ? self::json(200, ['data' => $r->data]) : self::failure($r);
        }
        if ($what === 'agent_update_push' && $job === null) {
            if ($method !== 'POST') {
                return self::json(405, ['error' => 'Method not allowed', 'code' => 'method_not_allowed']);
            }
            [$in, $bad] = $this->jsonBody($req);
            if ($bad !== null) {
                return $bad;
            }
            if (!is_string($in['version'] ?? null)) {
                return self::json(422, ['error' => 'version is required (for example 0.9.7).', 'code' => 'invalid']);
            }
            $r = $this->actions->pushAgentUpdate($who, $id, $in['version']);

            return $r->ok ? self::json(200, ['ok' => true, 'version' => $r->data['version'] ?? null]) : self::failure($r);
        }
        if ($this->remoteApi !== null && ($what !== 'remote' || $method !== 'POST' || $job !== null) && in_array($what, ['services', 'processes', 'files', 'logs', 'remote', 'mesh', 'storage'], true)
            && ($routed = $this->remoteApi->device($req, $who, $id, $seg)) !== null) {
            return $routed;
        }
        if ($what === 'remote' && $method === 'POST') {
            [$in, $bad] = $this->jsonBody($req);
            if ($bad !== null) {
                return $bad;
            }
            $view = $in['view'] ?? 'desktop';
            if (!is_string($view)) {
                return self::json(422, ['error' => 'The view must be desktop, terminal or files.', 'code' => 'invalid']);
            }
            $consoleKind = $in['console_kind'] ?? null;
            if ($consoleKind !== null && !is_string($consoleKind)) {
                return self::json(422, ['error' => 'The console kind must be desktop, terminal, terminal-ps or files.', 'code' => 'invalid']);
            }
            $r = $this->actions->launchRemote($who, $id, !empty($in['force']), $req->clientIp, $req->userAgent, $view, ($in['console'] ?? false) === true, $consoleKind);
            if ($r->ok && array_key_exists('console', $r->data)) {
                return self::json(200, ['url' => $r->data['url'] ?? null, 'session_id' => $r->data['session_id'] ?? null, 'console' => $r->data['console']]);
            }

            return $r->ok ? self::json(200, ['url' => $r->data['url'] ?? null, 'session_id' => $r->data['session_id'] ?? null]) : self::failure($r);
        }

        if ($what === 'patches' && $this->patchApi !== null && ($routed = $this->patchApi->device($req, $who, $id, $seg)) !== null) {
            return $routed;
        }
        if ($what === 'changes' && $this->changeApi !== null && ($routed = $this->changeApi->device($req, $who, $id, $seg)) !== null) {
            return $routed;
        }
        if ($what === 'hypervisor' && $this->hypervisorApi !== null && ($routed = $this->hypervisorApi->device($req, $who, $id, $seg)) !== null) {
            return $routed;
        }
        if ($what === 'vulnerabilities' && $this->vulnApi !== null) {
            return $this->vulnApi->device($req, $who, $id, $seg);
        }
        if ($what === 'security' && $this->securityApi !== null) {
            return $this->securityApi->device($req, $who, $id, $seg);
        }
        if ($what === 'suspension' && $this->suspensionApi !== null && ($routed = $this->suspensionApi->device($req, $who, $id, $seg)) !== null) {
            return $routed;
        }
        if ($what === 'autoinstall' && $this->autoInstallApi !== null && ($routed = $this->autoInstallApi->device($req, $who, $id, $seg)) !== null) {
            return $routed;
        }
        if ($what === 'deployments' && $this->deployApi !== null && ($routed = $this->deployApi->device($req, $who, $id, $seg)) !== null) {
            return $routed;
        }
        if ($this->alerting !== null && in_array($what, ['alerts', 'alerting', 'maintenance', 'parent', 'checks'], true) && ($routed = $this->alerting->device($req, $who, $id, $seg)) !== null) {
            return $routed;
        }
        if ($what === 'policy' && $job === null && $method === 'GET' && $this->read->automation() !== null) {
            $eff = $this->read->automation()->effectivePolicy($dev);
            if (!$this->mayReadScripts($who->userId)) {
                $eff['checks'] = \RivetCore\Rmm\Policy\PolicyStore::withoutScriptBodies($eff['checks']);   // CR17 (CORE-DS-37): the merged checks of the device carry the script text too
                $eff['layers'] = \RivetCore\Rmm\Policy\PolicyStore::withoutScriptBodies($eff['layers']);   // and so do the layers' settings and overrides
            }

            return self::json(200, $eff);
        }
        if ($what === 'fields' && $this->read->automation() !== null) {
            if ($job === null && $method === 'GET') {
                return self::json(200, ['data' => $this->read->automation()->deviceFields($dev)]);
            }
            if ($job !== null && ctype_digit($job) && ($method === 'PUT' || $method === 'POST') && $this->fields !== null && $op === null) {
                [$in, $bad] = $this->jsonBody($req);

                return $bad ?? self::action($this->fields->setValue($who, (int) $job, $id, $in['value'] ?? null), static fn (ActionResult $r): array => ['value' => $r->data['value'] ?? null]);
            }
        }

        if ($this->inventory !== null) {
            switch ($what) {
                case 'software':
                    return $this->deviceSoftware($req, $who, $method, $id, $job);
                case 'tags':
                    return $this->deviceTags($req, $who, $method, $id, $job);
                case 'checks':
                    if ($method === 'GET' && $job !== null && $op === 'history' && !isset($seg[4])) {
                        return self::json(200, $this->read->checkHistory($id, $job, (int) ($req->query['hours'] ?? 24)));
                    }
                    break;
                case 'live':
                    if ($method === 'GET' && $job === null) {
                        $live = $this->read->deviceLive($dev, $req->header('if-none-match'));
                        $headers = ['Content-Type' => 'application/json', 'ETag' => $live['etag']];

                        return $live['body'] === null ? new RmmResponse(304, ['ETag' => $live['etag']], null)
                            : new RmmResponse(200, $headers, (string) json_encode($live['body'], JSON_INVALID_UTF8_SUBSTITUTE | JSON_PRESERVE_ZERO_FRACTION));
                    }
                    break;
                case 'network':
                    if ($method === 'GET' && $job === null) {
                        return self::json(200, $this->read->networkPeak($id, (int) ($req->query['hours'] ?? 24)));
                    }
                    break;
            }
        }

        return self::notFound();
    }

    /** CORE-DS-37: script text is shown to whoever may run saved scripts, as on the scripts routes. */
    private function mayReadScripts(int $uid): bool
    {
        return $this->authz->allowed($uid, RmmAbility::JOB_RUN_SAVED, 0);
    }

    /** @param list<string> $seg */
    private function automationRoute(RmmRequest $req, RmmPrincipal $who, string $method, array $seg): RmmResponse
    {
        $uid = $who->userId;
        $read = $this->read->automation();
        if ($read === null) {
            return self::notFound();
        }
        $denied = $this->authz->check($uid, RmmAbility::DEVICE_VIEW, 0);
        if ($denied !== null) {
            return self::json(403, ['error' => $denied, 'code' => 'forbidden']);
        }
        $kind = $seg[0];
        $rid = isset($seg[1]) && ctype_digit($seg[1]) ? (int) $seg[1] : null;
        $sub = $seg[2] ?? null;
        $sub2 = $seg[3] ?? null;
        $limit = max(1, min(500, (int) ($req->query['limit'] ?? 100)));
        $offset = max(0, (int) ($req->query['offset'] ?? 0));
        $noMethod = self::json(405, ['error' => 'Method not allowed', 'code' => 'method_not_allowed']);
        $put = $method === 'PATCH' || $method === 'PUT';

        if ($kind === 'runs') {
            if (($seg[1] ?? '') === 'preview' && !isset($seg[2]) && $this->scripts !== null) {
                if ($method !== 'POST') {
                    return $noMethod;
                }
                [$in, $bad] = $this->jsonBody($req);

                return $bad ?? self::action($this->scripts->previewTarget($who, $in), static fn (ActionResult $r): array => $r->data);
            }
            if ($method !== 'POST' || isset($seg[1]) || $this->scripts === null) {
                return isset($seg[1]) || $this->scripts === null ? self::notFound() : $noMethod;
            }
            [$in, $bad] = $this->jsonBody($req);
            if ($bad !== null) {
                return $bad;
            }
            $r = $this->scripts->runOnTarget($who, $in);
            if ($r->ok && $r->code === 'pending_approval') {
                return self::json(202, ['state' => 'pending_approval', 'approval_id' => $r->data['approval_id'] ?? null, 'device_count' => $r->data['device_count'] ?? null,
                    'other_rmm_count' => $r->data['other_rmm_count'] ?? 0, 'skipped_other_rmm' => $r->data['skipped_other_rmm'] ?? 0]);
            }

            return $r->ok ? self::json(201, $r->data) : self::failure($r);
        }

        if ($kind === 'policies') {
            $store = $read->policyStore();
            if (!isset($seg[1])) {
                if ($method === 'GET') {
                    $list = $store->all();
                    if (($req->query['assignments'] ?? '') === '1') {
                        // additive: each policy's assignments (what GET policies/{id} shows) in one read, under the same visibility; `assignments` stays the count
                        $by = $store->assignmentsByPolicy();
                        $seen = [];
                        foreach ($list as $i => $p) {
                            $list[$i]['assignment_list'] = $this->visibleAssignments($uid, $by[(int) $p['policy_id']] ?? [], $seen);
                        }
                    }

                    return self::json(200, ['data' => $this->mayReadScripts($uid) ? $list : \RivetCore\Rmm\Policy\PolicyStore::withoutScriptBodies($list)]);   // CORE-DS-37
                }
                if ($method === 'POST' && $this->policies !== null) {
                    [$in, $bad] = $this->jsonBody($req);

                    return $bad ?? self::action($this->policies->create($who, $in), static fn (ActionResult $r): array => ['policy' => $r->data['policy'] ?? null]);
                }

                return $noMethod;
            }
            if ($rid === null) {
                return self::notFound();
            }
            if ($sub === null) {
                if ($method === 'GET') {
                    $d = $read->policyDetail($rid, ($req->query['versions'] ?? '') !== '0');
                    $d['assignments'] = $this->visibleAssignments($uid, $d['assignments']);
                    if (!$this->mayReadScripts($uid)) {
                        $d['policy'] = \RivetCore\Rmm\Policy\PolicyStore::withoutScriptBodies($d['policy']);   // CORE-DS-37
                        $d['assignments'] = \RivetCore\Rmm\Policy\PolicyStore::withoutScriptBodies($d['assignments']);   // CR18: an assignment's overrides can carry a script check too
                    }

                    return $d['policy'] === null ? self::json(404, ['error' => 'Policy not found.', 'code' => 'not_found']) : self::json(200, $d);
                }
                if ($put && $this->policies !== null) {
                    [$in, $bad] = $this->jsonBody($req);

                    return $bad ?? self::action($this->policies->update($who, $rid, $in), static fn (ActionResult $r): array => ['policy' => $r->data['policy'] ?? null]);
                }
                if ($method === 'DELETE' && $this->policies !== null) {
                    return self::action($this->policies->delete($who, $rid), static fn (ActionResult $r): array => ['ok' => true]);
                }

                return $noMethod;
            }
            if ($sub === 'versions' && $method === 'GET' && $sub2 === null) {
                $withBody = ($req->query['body'] ?? '') === '1';
                if ($withBody && !$this->mayReadScripts($uid)) {
                    return self::json(403, ['error' => 'Reading the bodies of earlier policy versions needs the grant to run saved scripts.', 'code' => 'forbidden']);   // CORE-DS-37
                }

                return self::json(200, ['data' => $store->versions($rid, $withBody)]);
            }
            if ($sub === 'assignments' && $this->policies !== null) {
                if ($sub2 === null && $method === 'POST') {
                    [$in, $bad] = $this->jsonBody($req);

                    return $bad ?? self::action($this->policies->assign($who, $rid, $in), static fn (ActionResult $r): array => ['assignment' => $r->data['assignment'] ?? null]);
                }
                if ($sub2 !== null && ctype_digit($sub2) && $method === 'DELETE' && !isset($seg[4])) {
                    $a = $store->assignment((int) $sub2);
                    if ($a === null || (int) $a['policy_id'] !== $rid) {
                        return self::json(404, ['error' => 'Assignment not found.', 'code' => 'not_found']);
                    }

                    return self::action($this->policies->unassign($who, (int) $sub2), static fn (ActionResult $r): array => ['ok' => true]);
                }
            }

            return self::notFound();
        }

        if ($kind === 'scripts') {
            $lib = $read->scriptService();
            $canBody = $this->authz->allowed($uid, RmmAbility::JOB_RUN_SAVED, 0);
            if (!isset($seg[1])) {
                if ($method === 'GET') {
                    $r = $lib->all(['q' => (string) ($req->query['q'] ?? ''), 'language' => (string) ($req->query['language'] ?? ''), 'tag' => (string) ($req->query['tag'] ?? ''),
                        'include_retired' => ($req->query['include_retired'] ?? '') === '1', 'limit' => $limit, 'offset' => $offset]);

                    return self::json(200, ['data' => $r['items'], 'total' => $r['total']]);
                }
                if ($method === 'POST' && $this->scripts !== null) {
                    [$in, $bad] = $this->jsonBody($req);

                    return $bad ?? self::action($this->scripts->createScript($who, $in), static fn (ActionResult $r): array => ['script' => $r->data['script'] ?? null]);
                }

                return $noMethod;
            }
            if ($rid === null) {
                return self::notFound();
            }
            if ($sub === null) {
                if ($method === 'GET') {
                    $s = $lib->get($rid, $canBody && ($req->query['body'] ?? '') === '1');

                    return $s === null ? self::json(404, ['error' => 'Script not found.', 'code' => 'not_found']) : self::json(200, ['script' => $s]);
                }
                if ($put && $this->scripts !== null) {
                    [$in, $bad] = $this->jsonBody($req);

                    return $bad ?? self::action($this->scripts->updateScript($who, $rid, $in), static fn (ActionResult $r): array => ['script' => $r->data['script'] ?? null]);
                }
                if ($method === 'DELETE' && $this->scripts !== null) {
                    return self::action($this->scripts->retireScript($who, $rid, true), static fn (ActionResult $r): array => ['ok' => true]);
                }

                return $noMethod;
            }
            if ($sub === 'restore' && $method === 'POST' && $this->scripts !== null) {
                return self::action($this->scripts->retireScript($who, $rid, false), static fn (ActionResult $r): array => ['ok' => true]);
            }
            if ($sub === 'resign' && $method === 'POST' && $this->scripts !== null) {
                return self::action($this->scripts->resignScript($who, $rid), static fn (ActionResult $r): array => ['versions' => $r->data['versions'] ?? 0]);
            }
            if ($lib->get($rid) === null) {
                return self::json(404, ['error' => 'Script not found.', 'code' => 'not_found']);
            }
            if ($sub === 'versions' && $method === 'GET') {
                if ($sub2 === null) {
                    return self::json(200, ['data' => $lib->versions($rid)]);
                }
                if (ctype_digit($sub2) && !isset($seg[4])) {
                    if (!$canBody) {
                        return self::json(403, ['error' => $this->authz->denial(RmmAbility::JOB_RUN_SAVED), 'code' => 'forbidden']);
                    }
                    $v = $lib->version($rid, (int) $sub2);

                    return $v === null ? self::json(404, ['error' => 'Version not found.', 'code' => 'not_found']) : self::json(200, ['version' => $v]);
                }
            }
            if ($sub === 'runs' && $method === 'GET' && $sub2 === null) {
                if (!$canBody) {
                    return self::json(403, ['error' => $this->authz->denial(RmmAbility::JOB_RUN_SAVED), 'code' => 'forbidden']);
                }

                // Scoped in SQL to the caller's clients, then to the clients they may run jobs on (the grant is per client); the limit counts what is left.
                $visible = $this->authz->visibleClientIds($uid);
                $rows = [];
                $off = 0;
                for ($page = 0; $page < 10 && count($rows) < $limit; ++$page) {
                    $chunk = $read->scriptRuns($rid, 200, $visible, $off);
                    foreach ($chunk as $row) {
                        if (count($rows) < $limit && $this->authz->allowed($uid, RmmAbility::JOB_RUN_SAVED, (int) $row['client_id'])) {
                            unset($row['client_id']);
                            $rows[] = $row;
                        }
                    }
                    if (count($chunk) < 200) {
                        break;
                    }
                    $off += 200;
                }

                return self::json(200, ['data' => $rows]);
            }

            return self::notFound();
        }

        if ($kind === 'approvals') {
            $svc = $read->approvalService();
            if (!isset($seg[1])) {
                if ($method !== 'GET') {
                    return $noMethod;
                }
                $f = ['state' => (string) ($req->query['state'] ?? ''), 'kind' => (string) ($req->query['kind'] ?? '')];
                if ($this->authz->visibleClientIds($uid) === null) {
                    $r = $svc->all($f + ['limit' => $limit, 'offset' => $offset]);

                    return self::json(200, ['data' => array_map(fn (array $a): array => $this->scripts?->confirmationView($a) ?? $a, $r['items']), 'total' => $r['total']]);
                }
                // A restricted caller sees their own requests and those that lie inside their clients; filtering happens before the limit.
                $items = [];
                foreach ($svc->all($f + ['limit' => 200, 'offset' => 0])['items'] as $a) {
                    if ($this->approvalSeen($uid, $a)) {
                        $items[] = $a;
                    }
                }

                return self::json(200, ['data' => array_map(fn (array $a): array => $this->scripts?->confirmationView($a) ?? $a, array_slice($items, $offset, $limit)), 'total' => count($items)]);
            }
            if ($rid === null) {
                return self::notFound();
            }
            $a = $svc->get($rid);
            if ($a !== null && !$this->approvalSeen($uid, $a)) {
                $a = null;   // out of scope looks exactly like missing
            }
            if ($a === null) {
                return self::json(404, ['error' => 'Approval not found.', 'code' => 'not_found']);
            }
            if ($sub === null && $method === 'GET') {
                $a = $this->scripts?->confirmationView($a) ?? $a;
                // 1.0.0: a free-form or edition-saved run froze its TEXT: whoever may approve it, may run free-form scripts on its client, or asked for it reads exactly
                // what would run. rmm.job.run_saved alone does not (it can neither run nor approve free-form text, and the text may hold pasted credentials).
                if ($a['kind'] === 'adhoc' && ($a['state'] ?? '') === 'pending_approval' && ($frozen = $svc->requestOf($rid)) !== null) {
                    $c = (int) (($frozen['client_ids'] ?? [0])[0] ?? 0);
                    if ((int) ($a['requested_by'] ?? 0) === $uid || $this->authz->allowed($uid, RmmAbility::JOB_APPROVE, $c) || $this->authz->allowed($uid, RmmAbility::JOB_RUN_SCRIPT, $c)) {
                        $a['request'] = ['source' => $frozen['source'] ?? null, 'job_type' => $frozen['job_type'] ?? null, 'script' => $frozen['script'] ?? null, 'body_sha256' => $frozen['body_sha256'] ?? null,
                            'params' => $frozen['params'] ?? null, 'timeout_s' => $frozen['timeout_s'] ?? null, 'target' => $frozen['target'] ?? null, 'user_session' => $frozen['user_session'] ?? null];
                    }
                }

                return self::json(200, ['approval' => $a]);
            }
            if ($method === 'POST' && $this->scripts !== null && !isset($seg[3])) {
                [$in, $bad] = $this->jsonBody($req);
                if ($bad !== null) {
                    return $bad;
                }
                $note = is_string($in['note'] ?? null) ? $in['note'] : '';
                if ($sub === 'approve' || $sub === 'reject') {
                    return self::action($this->scripts->decide($who, $rid, $sub === 'approve', $note), static fn (ActionResult $r): array => ['approval_id' => $r->data['approval_id'] ?? null, 'state' => $r->data['state'] ?? null, 'result' => $r->data['result'] ?? null]
                        + (isset($r->data['next_stage']) ? ['next_stage' => $r->data['next_stage']] : []));
                }
                if ($sub === 'cancel') {
                    return self::action($this->scripts->cancel($who, $rid), static fn (ActionResult $r): array => ['ok' => true]);
                }
            }

            return self::notFound();
        }

        if ($kind === 'schedules') {
            $svc = $read->scheduleService();
            if (!isset($seg[1])) {
                if ($method === 'GET') {
                    // TEN-2: a caller limited to some clients sees the schedules that run on their own clients and devices, not the others'.
                    $rows = array_values(array_filter($svc->all(), fn (array $s): bool => $this->scheduleSeen($uid, $s)));

                    return self::json(200, ['data' => $svc->withReach($rows, $this->authz->visibleClientIds($uid))]);
                }
                if ($method === 'POST' && $this->scripts !== null) {
                    [$in, $bad] = $this->jsonBody($req);

                    return $bad ?? self::schedule($this->scripts->saveSchedule($who, null, $in));
                }

                return $noMethod;
            }
            if ($seg[1] === 'state' && $sub === null && ($watch = $read->schedulerWatch()) !== null) {
                if ($method !== 'GET') {
                    return $noMethod;
                }
                $state = $watch->state($this->authz->visibleClientIds($uid));
                $state['start_notices'] = array_values(array_filter($state['start_notices'], fn (array $n): bool => ($s = $svc->get($n['schedule_id'])) !== null && $this->scheduleSeen($uid, $s)));

                return self::json(200, $state);
            }
            if ($rid === null) {
                return self::notFound();
            }
            if ($sub === null) {
                if ($method === 'GET') {
                    $s = $svc->get($rid);

                    return $s === null || !$this->scheduleSeen($uid, $s) ? self::json(404, ['error' => 'Schedule not found.', 'code' => 'not_found']) : self::json(200, ['schedule' => $svc->withReach([$s], $this->authz->visibleClientIds($uid))[0], 'runs' => $svc->runsFor($rid, $this->authz->visibleClientIds($uid), 20),
                        'start_notice' => $svc->startNotice($rid, $this->authz->visibleClientIds($uid)), 'last_result' => $svc->lastResult($rid, $this->authz->visibleClientIds($uid))]);
                }
                if ($put && $this->scripts !== null) {
                    [$in, $bad] = $this->jsonBody($req);

                    return $bad ?? self::schedule($this->scripts->saveSchedule($who, $rid, $in));
                }
                if ($method === 'DELETE' && $this->scripts !== null) {
                    return self::action($this->scripts->deleteSchedule($who, $rid), static fn (ActionResult $r): array => ['ok' => true]);
                }

                return $noMethod;
            }
            if ($sub === 'history' && $method === 'GET' && $sub2 === null) {
                $cur = $svc->get($rid);
                if ($cur === null || !$this->scheduleSeen($uid, $cur)) {
                    return self::json(404, ['error' => 'Schedule not found.', 'code' => 'not_found']);
                }
                $visible = $this->authz->visibleClientIds($uid);
                $only = isset($req->query['device_id']) ? (int) $req->query['device_id'] : null;
                if ($only !== null && $this->actions->visibleDevice($uid, $only) === null) {
                    return self::json(404, ['error' => 'Device not found.', 'code' => 'not_found']);
                }
                $rows = $svc->history($rid, $only, $limit, $offset, $visible);

                return self::json(200, ['data' => $rows]);
            }

            return self::notFound();
        }

        // fields
        $svc = $read->fieldService();
        if (!isset($seg[1])) {
            if ($method === 'GET') {
                return self::json(200, ['data' => $svc->fields(isset($req->query['scope']) && $req->query['scope'] !== '' ? (string) $req->query['scope'] : null)]);
            }
            if ($method === 'POST' && $this->fields !== null) {
                [$in, $bad] = $this->jsonBody($req);

                return $bad ?? self::action($this->fields->define($who, $in), static fn (ActionResult $r): array => ['field' => $r->data['field'] ?? null]);
            }

            return $noMethod;
        }
        if ($rid === null) {
            return self::notFound();
        }
        if ($sub === null) {
            if ($put && $this->fields !== null) {
                [$in, $bad] = $this->jsonBody($req);

                return $bad ?? self::action($this->fields->change($who, $rid, $in), static fn (ActionResult $r): array => ['field' => $r->data['field'] ?? null]);
            }
            if ($method === 'DELETE' && $this->fields !== null) {
                return self::action($this->fields->delete($who, $rid), static fn (ActionResult $r): array => ['ok' => true]);
            }
            if ($method === 'GET') {
                $f = $svc->field($rid);

                return $f === null ? self::json(404, ['error' => 'Field not found.', 'code' => 'not_found']) : self::json(200, ['field' => $f]);
            }

            return $noMethod;
        }
        if ($sub === 'values' && $sub2 !== null && ctype_digit($sub2) && !isset($seg[4]) && $this->fields !== null && ($method === 'PUT' || $method === 'POST')) {
            [$in, $bad] = $this->jsonBody($req);

            return $bad ?? self::action($this->fields->setValue($who, $rid, (int) $sub2, $in['value'] ?? null, (int) ($in['client_id'] ?? 0)), static fn (ActionResult $r): array => ['value' => $r->data['value'] ?? null]);
        }

        return self::notFound();
    }

    /**
     * Assignments a restricted caller may know about: a client or device scope only when it lies inside their clients (global, site, group and tag scopes name
     * no device and stay visible).
     *
     * @param list<array<string,mixed>> $rows
     * @param array<int,bool> $deviceSeen device id => visible, shared across calls of one request so a device is checked once
     * @return list<array<string,mixed>>
     */
    private function visibleAssignments(int $uid, array $rows, array &$deviceSeen = []): array
    {
        $visible = $this->authz->visibleClientIds($uid);
        if ($visible === null) {
            return $rows;
        }

        return array_values(array_filter($rows, function (array $a) use ($uid, $visible, &$deviceSeen): bool {
            return match ($a['scope_type']) {
                'client' => in_array((int) $a['scope_id'], $visible, true),
                'device' => $deviceSeen[(int) $a['scope_id']] ??= $this->actions->visibleDevice($uid, (int) $a['scope_id']) !== null,   // one check per device however many policies name it
                default => true,
            };
        }));
    }

    /** @param array<string,mixed> $approval */
    private function approvalSeen(int $uid, array $approval): bool
    {
        return $this->scripts !== null ? $this->scripts->approvalVisible($uid, $approval) : $this->authz->visibleClientIds($uid) === null;
    }

    /** @param array<string,mixed> $schedule */
    private function scheduleSeen(int $uid, array $schedule): bool
    {
        return $this->scripts !== null ? $this->scripts->scheduleVisible($uid, $schedule) : $this->authz->visibleClientIds($uid) === null;
    }

    /** A saved schedule: 201/200 with the schedule, or 202 when it waits for an approval. */
    private static function schedule(ActionResult $r): RmmResponse
    {
        if (!$r->ok) {
            return self::failure($r);
        }

        return self::json($r->http, ['schedule' => $r->data['schedule'] ?? null, 'device_count' => $r->data['device_count'] ?? null,
            'other_rmm_count' => $r->data['other_rmm_count'] ?? 0, 'skipped_other_rmm' => $r->data['skipped_other_rmm'] ?? 0]
            + ($r->code === 'pending_approval' ? ['state' => 'pending_approval', 'approval_id' => $r->data['approval_id'] ?? null] : []));
    }

    /** @param list<string> $seg */
    private function fleetRoute(RmmRequest $req, RmmPrincipal $who, string $method, array $seg): RmmResponse
    {
        $uid = $who->userId;
        $inv = $this->inventory;
        if ($inv === null) {
            return self::notFound();
        }
        $denied = $this->authz->check($uid, RmmAbility::DEVICE_VIEW, 0);
        if ($denied !== null) {
            return self::json(403, ['error' => $denied, 'code' => 'forbidden']);
        }
        $limit = max(1, min(500, (int) ($req->query['limit'] ?? 100)));
        $offset = max(0, (int) ($req->query['offset'] ?? 0));
        $kind = $seg[0];
        $rid = isset($seg[1]) && ctype_digit($seg[1]) ? (int) $seg[1] : null;
        $sub = $seg[2] ?? null;

        if ($kind === 'software') {
            if ($method !== 'GET') {
                return self::json(405, ['error' => 'Method not allowed', 'code' => 'method_not_allowed']);
            }
            $visible = $this->authz->visibleClientIds($uid);
            if (($seg[1] ?? null) === 'outdated' && !isset($seg[2])) {
                $name = (string) ($req->query['name'] ?? '');
                $min = (string) ($req->query['min_version'] ?? '');
                if (trim($name) === '' || trim($min) === '') {
                    return self::json(422, ['error' => 'name and min_version are required.', 'code' => 'invalid']);
                }

                return self::json(200, ['data' => $this->read->outdatedSoftware($name, $min, $visible, $limit)]);
            }
            if (isset($seg[1])) {
                return self::notFound();
            }
            $c = $this->read->softwareCatalog(isset($req->query['q']) ? (string) $req->query['q'] : null, $visible, $limit, $offset);

            return self::json(200, ['data' => $c['items'], 'total' => $c['total']]);
        }

        if ($kind === 'tags') {
            if ($rid === null && !isset($seg[1])) {
                if ($method === 'GET') {
                    return self::json(200, ['data' => $this->read->tags($this->authz->visibleClientIds($uid))]);
                }
                if ($method === 'POST') {
                    [$in, $bad] = $this->jsonBody($req);

                    return $bad ?? self::action($inv->createTag($who, $in), fn (ActionResult $r): array => ['tag' => $r->data['tag'] ?? null]);
                }

                return self::json(405, ['error' => 'Method not allowed', 'code' => 'method_not_allowed']);
            }
            if ($rid !== null && $sub === null) {
                if ($method === 'PATCH' || $method === 'PUT') {
                    [$in, $bad] = $this->jsonBody($req);

                    return $bad ?? self::action($inv->updateTag($who, $rid, $in), fn (ActionResult $r): array => ['tag' => $r->data['tag'] ?? null]);
                }
                if ($method === 'DELETE') {
                    return self::action($inv->deleteTag($who, $rid), static fn (ActionResult $r): array => ['ok' => true]);
                }

                return self::json(405, ['error' => 'Method not allowed', 'code' => 'method_not_allowed']);
            }

            return self::notFound();
        }

        // groups
        if (!isset($seg[1])) {
            if ($method === 'GET') {
                return self::json(200, ['data' => $this->read->groups($this->authz->visibleClientIds($uid))]);
            }
            if ($method === 'POST') {
                [$in, $bad] = $this->jsonBody($req);

                return $bad ?? self::action($inv->createGroup($who, $in), fn (ActionResult $r): array => ['group' => $r->data['group'] ?? null]);
            }

            return self::json(405, ['error' => 'Method not allowed', 'code' => 'method_not_allowed']);
        }
        if ($rid === null) {
            return self::notFound();
        }
        if ($sub === null) {
            if ($method === 'GET') {
                $g = null;
                foreach ($this->read->groups($this->authz->visibleClientIds($uid)) as $row) {
                    if ($row['group_id'] === $rid) {
                        $g = $row;
                    }
                }
                if ($g === null) {
                    return self::json(404, ['error' => 'Group not found.', 'code' => 'not_found']);
                }
                $list = $this->read->listDevices(['group' => $rid], $this->authz->visibleClientIds($uid), min(200, $limit), $offset, false);

                return self::json(200, ['group' => $g, 'devices' => $list['items'], 'total' => $list['total']]);
            }
            if ($method === 'PATCH' || $method === 'PUT') {
                [$in, $bad] = $this->jsonBody($req);

                return $bad ?? self::action($inv->updateGroup($who, $rid, $in), fn (ActionResult $r): array => ['group' => $r->data['group'] ?? null]);
            }
            if ($method === 'DELETE') {
                return self::action($inv->deleteGroup($who, $rid), static fn (ActionResult $r): array => ['ok' => true]);
            }

            return self::json(405, ['error' => 'Method not allowed', 'code' => 'method_not_allowed']);
        }
        if ($sub === 'devices' && !isset($seg[3]) && $method === 'POST') {
            [$in, $bad] = $this->jsonBody($req);
            if ($bad !== null) {
                return $bad;
            }

            return self::action($inv->addGroupDevices($who, $rid, is_array($in['device_ids'] ?? null) ? array_values($in['device_ids']) : []), static fn (ActionResult $r): array => ['added' => $r->data['added'] ?? 0]);
        }
        if ($sub === 'devices' && isset($seg[3]) && ctype_digit($seg[3]) && !isset($seg[4]) && $method === 'DELETE') {
            return self::action($inv->removeGroupDevice($who, $rid, (int) $seg[3]), static fn (ActionResult $r): array => ['ok' => true]);
        }
        if ($sub === 'tags' && !isset($seg[3]) && ($method === 'PUT' || $method === 'POST')) {
            [$in, $bad] = $this->jsonBody($req);
            if ($bad !== null) {
                return $bad;
            }

            return self::action($inv->setGroupTags($who, $rid, is_array($in['tag_ids'] ?? null) ? array_values($in['tag_ids']) : []), static fn (ActionResult $r): array => ['ok' => true]);
        }

        return self::notFound();
    }

    private function deviceSoftware(RmmRequest $req, RmmPrincipal $who, string $method, int $id, ?string $sub): RmmResponse
    {
        $limit = max(1, min(500, (int) ($req->query['limit'] ?? 100)));
        $offset = max(0, (int) ($req->query['offset'] ?? 0));
        if ($sub === null && $method === 'GET') {
            $r = $this->read->softwareFor($id, ['q' => $req->query['q'] ?? '', 'limit' => $limit, 'offset' => $offset, 'include_removed' => ($req->query['include_removed'] ?? '') === '1']);

            return self::json(200, ['data' => $r['items'], 'total' => $r['total'], 'state' => $this->read->softwareState($id)]);
        }
        if ($sub === 'history' && $method === 'GET') {
            $r = $this->read->softwareHistory($id, isset($req->query['name']) ? (string) $req->query['name'] : null, $limit, $offset);

            return self::json(200, ['data' => $r['items'], 'total' => $r['total']]);
        }
        if ($sub === 'refresh' && $method === 'POST' && $this->inventory !== null) {
            return self::action($this->inventory->refreshSoftware($who, $id), static fn (ActionResult $r): array => ['ok' => true, 'state' => 'queued']);
        }

        return self::notFound();
    }

    private function deviceTags(RmmRequest $req, RmmPrincipal $who, string $method, int $id, ?string $tagId): RmmResponse
    {
        if ($tagId === null && $method === 'GET') {
            return self::json(200, ['data' => $this->read->deviceTags($id), 'groups' => $this->read->deviceGroups($id)]);
        }
        if ($this->inventory === null) {
            return self::notFound();
        }
        if ($tagId === null && $method === 'POST') {
            [$in, $bad] = $this->jsonBody($req);
            if ($bad !== null) {
                return $bad;
            }
            $tag = $in['tag'] ?? null;
            if (!(is_string($tag) && $tag !== '') && !is_int($tag)) {
                return self::json(422, ['error' => 'tag must be a tag name or id.', 'code' => 'invalid']);
            }

            return self::action($this->inventory->tagDevice($who, $id, is_string($tag) && ctype_digit($tag) ? (int) $tag : $tag), static fn (ActionResult $r): array => ['tag' => $r->data['tag'] ?? null]);
        }
        if ($tagId !== null && ctype_digit($tagId) && $method === 'DELETE') {
            return self::action($this->inventory->untagDevice($who, $id, (int) $tagId), static fn (ActionResult $r): array => ['ok' => true]);
        }

        return self::notFound();
    }

    /**
     * @param \Closure(ActionResult):array<string,mixed> $body the success body
     */
    private static function action(ActionResult $r, \Closure $body): RmmResponse
    {
        return $r->ok ? self::json($r->http, $body($r)) : self::failure($r);
    }

    /**
     * CORE-API-7: the {@see WRITE_PRECHECK} answer for this request: null when the route is not listed or the caller holds one of its abilities (at
     * `$clientId`), else the 403 the action would give, before any body is read.
     *
     * @param list<string> $seg
     */
    private function writePrecheck(int $uid, string $method, array $seg, int $clientId): ?RmmResponse
    {
        foreach (self::WRITE_PRECHECK as [$pattern, $methods, $abilities]) {
            if (count($pattern) !== count($seg) || !in_array($method, $methods, true)) {
                continue;
            }
            foreach ($pattern as $i => $p) {
                if ($p === '#' ? !ctype_digit($seg[$i]) : $p !== $seg[$i]) {
                    continue 2;
                }
            }
            $first = null;
            foreach ($abilities as $ability) {
                $denied = $this->authz->check($uid, $ability, $clientId);
                if ($denied === null) {
                    return null;
                }
                $first ??= $denied;
            }

            return self::json(403, ['error' => (string) $first, 'code' => 'forbidden']);
        }

        return null;
    }

    /**
     * The JSON object body ('' is an empty object).
     *
     * @return array{0:array<string,mixed>,1:?RmmResponse} [body, error response]
     */
    private function jsonBody(RmmRequest $req): array
    {
        if ($req->declaredLength !== null && $req->declaredLength > self::MAX_BODY) {
            return [[], self::json(413, ['error' => 'Request body too large.', 'code' => 'too_large'])];
        }
        $raw = $req->bodyStream === null ? '' : stream_get_contents($req->bodyStream, self::MAX_BODY + 1);
        if ($raw === false || strlen($raw) > self::MAX_BODY) {
            return [[], self::json(413, ['error' => 'Request body too large.', 'code' => 'too_large'])];
        }
        if ($raw === '') {
            return [[], null];
        }
        $body = json_decode($raw, true);
        if (!is_array($body)) {
            return [[], self::json(400, ['error' => 'Request body must be a JSON object'])];
        }

        /** @var array<string,mixed> $body */
        return [$body, null];
    }

    private static function failure(ActionResult $r): RmmResponse
    {
        if ($r->code === 'suspended' && isset($r->data['suspension_id'])) {
            return self::json($r->http, ['error' => $r->message, 'code' => $r->code, 'suspension_id' => $r->data['suspension_id']]);   // which suspension to lift
        }

        return self::json($r->http, ['error' => $r->message, 'code' => $r->code] + array_intersect_key($r->data, ['reasons' => 1, 'detail' => 1]));   // why no computer of a target ran a script
    }

    private static function notFound(): RmmResponse
    {
        return self::json(404, ['error' => 'Not found', 'code' => 'not_found']);
    }

    /**
     * Plain JSON, as the edition's api_response() emits it: Content-Type only (no Cache-Control), PHP's default encoding flags
     * (escaped slashes) plus substitution of invalid UTF-8 so a hostile device string can never blank a whole response.
     *
     * @param array<mixed> $data
     */
    private static function json(int $status, array $data): RmmResponse
    {
        return new RmmResponse($status, ['Content-Type' => 'application/json'], (string) json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE));
    }
}
