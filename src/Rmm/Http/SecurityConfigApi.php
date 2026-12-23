<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Http;

use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Security\Config\ApprovalPolicy;
use RivetCore\Security\Config\ConfigActor;
use RivetCore\Security\Config\ConfigAgentDispatcher;
use RivetCore\Security\Config\ConfigApprovalService;
use RivetCore\Security\Config\ConfigCompanyScope;
use RivetCore\Security\Config\ConfigLayer;
use RivetCore\Security\Config\ConfigDeploymentService;
use RivetCore\Security\Config\ConfigDriftDetector;
use RivetCore\Security\Config\ConfigFormat;
use RivetCore\Security\Config\ConfigProfile;
use RivetCore\Security\Config\ConfigProfileStore;
use RivetCore\Security\Config\ConfigRevision;
use RivetCore\Security\Config\DeploymentState;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityRoleResolver;

/**
 * Configuration management routes of the technician REST API (`security_config/...`): profiles, revisions, validate, publish, approve and reject, deployments
 * (list, create, start, promote, cancel, retry, rollback), the approvals queue (`GET revisions`), drift and the approval policy. Starting, promoting, retrying and rolling back also queue the signed agent jobs
 * ({@see ConfigAgentDispatcher}); the response is the deployment as before, the devices move on as the agents report. Gated by the `config_management` switch (404 `disabled`), `rmm.device.view`, the client
 * scope (404) and the Security ability of the action (`config.edit`, `config.approve`, `config.deploy`, `security.view`, `security.manage`; 403).
 *
 * The approval rule is the services' own ({@see ConfigApprovalService}), applied to the role the edition reports for the caller ({@see SecurityRoleResolver}):
 * a super admin's revision needs no second approval, a technician's needs a super admin or manager, and the author never decides their own. A role the edition does
 * not report is `technician`. Exact JSON in docs/modules/security-api.md.
 *
 * @api
 */
final class SecurityConfigApi
{
    /** First path segments that are not a device id and belong here. */
    public const FLEET = ['security_config'];

    private const FEATURES = ['config_management'];

    public function __construct(
        private readonly SecurityHttp $http,
        private readonly ConfigProfileStore $profiles,
        private readonly ConfigApprovalService $approvals,
        private readonly ConfigDeploymentService $deployments,
        private readonly ConfigDriftDetector $drift,
        private readonly ?SecurityRoleResolver $roles = null,
        private readonly ?ConfigAgentDispatcher $agent = null,
        private readonly ?ConfigCompanyScope $company = null,
    ) {
    }

    /** @param list<string> $seg */
    public function fleet(RmmRequest $req, RmmPrincipal $who, array $seg): RmmResponse
    {
        $m = strtoupper($req->method);
        $r = array_slice($seg, 1);
        $a = $r[0] ?? '';
        $id = SecurityHttp::id($r[1] ?? null);
        $verb = $r[2] ?? null;
        $n = count($r);
        if ($a === 'company') {
            return $this->companyFleet($req, $who, array_slice($r, 1));
        }

        // [methods, ability, handler]; the first match wins. A path that matches nothing is a 404, a known path with another method a 405.
        $route = null;
        if ($n === 1 && $a === 'profiles') {
            $route = ['GET' => [SecurityAbility::VIEW, 'listProfiles'], 'POST' => [SecurityAbility::CONFIG_EDIT, 'createProfile']];
        } elseif ($n === 2 && $a === 'profiles' && $id !== null) {
            $route = ['GET' => [SecurityAbility::VIEW, 'getProfile'], 'PUT' => [SecurityAbility::CONFIG_EDIT, 'updateProfile'], 'PATCH' => [SecurityAbility::CONFIG_EDIT, 'updateProfile'], 'DELETE' => [SecurityAbility::CONFIG_EDIT, 'deleteProfile']];
        } elseif ($n === 3 && $a === 'profiles' && $id !== null && $verb === 'validate') {
            $route = ['POST' => [SecurityAbility::CONFIG_EDIT, 'validateProfile']];
        } elseif ($n === 3 && $a === 'profiles' && $id !== null && $verb === 'publish') {
            $route = ['POST' => [SecurityAbility::CONFIG_EDIT, 'publishProfile']];
        } elseif ($n === 3 && $a === 'profiles' && $id !== null && $verb === 'publish_outcome') {
            $route = ['GET' => [SecurityAbility::CONFIG_EDIT, 'publishOutcome']];
        } elseif ($n === 3 && $a === 'profiles' && $id !== null && $verb === 'revisions') {
            $route = ['GET' => [SecurityAbility::VIEW, 'listRevisions']];
        } elseif ($n === 1 && $a === 'revisions') {
            $route = ['GET' => [SecurityAbility::VIEW, 'revisionQueue']];
        } elseif ($n === 2 && $a === 'revisions' && $id !== null) {
            $route = ['GET' => [SecurityAbility::VIEW, 'getRevision']];
        } elseif ($n === 3 && $a === 'revisions' && $id !== null && ($verb === 'approve' || $verb === 'reject')) {
            $route = ['POST' => [SecurityAbility::CONFIG_APPROVE, $verb === 'approve' ? 'approve' : 'reject']];
        } elseif ($n === 1 && $a === 'deployments') {
            $route = ['GET' => [SecurityAbility::VIEW, 'listDeployments'], 'POST' => [SecurityAbility::CONFIG_DEPLOY, 'createDeployment']];
        } elseif ($n === 2 && $a === 'deployments' && $id !== null) {
            $route = ['GET' => [SecurityAbility::VIEW, 'getDeployment']];
        } elseif ($n === 3 && $a === 'deployments' && $id !== null && in_array($verb, ['start', 'promote', 'cancel', 'retry', 'rollback'], true)) {
            $route = ['POST' => [SecurityAbility::CONFIG_DEPLOY, 'deployment_' . $verb]];
        } elseif ($n === 1 && $a === 'drift') {
            $route = ['GET' => [SecurityAbility::VIEW, 'listDrift']];
        } elseif ($n === 3 && $a === 'drift' && $id !== null && $verb === 'resolve') {
            $route = ['POST' => [SecurityAbility::CONFIG_DEPLOY, 'resolveDrift']];
        } elseif ($n === 1 && $a === 'company_applies') {
            $route = ['GET' => [SecurityAbility::VIEW, 'companyApplies']];
        } elseif ($n === 1 && $a === 'approval_policy') {
            $route = ['GET' => [SecurityAbility::VIEW, 'getPolicy'], 'PUT' => [SecurityAbility::MANAGE, 'setPolicy'], 'PATCH' => [SecurityAbility::MANAGE, 'setPolicy']];
        }
        if ($route === null) {
            return $this->http->gate($who, self::FEATURES) ?? SecurityHttp::notFound();
        }
        if (!isset($route[$m])) {
            return $this->http->gate($who, self::FEATURES) ?? SecurityHttp::methodNotAllowed();
        }
        [$ability, $handler] = $route[$m];
        [$stop, $client, $in] = $this->http->enter($req, $who, self::FEATURES, $ability, null, $m !== 'GET' && $m !== 'DELETE');
        if ($stop !== null) {
            return $stop;
        }
        $actor = new ConfigActor($who->userId, $this->role($who->userId, $client));

        return SecurityHttp::guard(fn (): RmmResponse => $this->handle($handler, $req, $actor, $client, $id ?? 0, $in));
    }

    private function role(int $userId, int $client): string
    {
        $role = $this->roles === null ? '' : $this->roles->roleOf($userId, $client);

        return preg_match(ApprovalPolicy::ROLE_RE, $role) === 1 ? $role : ApprovalPolicy::TECHNICIAN;   // anything else fails closed
    }

    /** @param array<string,mixed> $in */
    private function handle(string $h, RmmRequest $req, ConfigActor $actor, int $client, int $id, array $in): RmmResponse
    {
        $uid = $actor->userId;
        switch ($h) {
            case 'listProfiles':
                $p = isset($req->query['provider']) && $req->query['provider'] !== '' ? $req->query['provider'] : null;

                return SecurityHttp::json(200, ['items' => array_map(self::profile(...), $this->profiles->list($uid, $client, $p, max(1, min(ConfigProfileStore::MAX_LIST, (int) ($req->query['limit'] ?? 100)))))]);
            case 'companyApplies':
                return SecurityHttp::json(200, ['client_id' => $client, 'items' => $this->profiles->companyApplies($uid, $client)]);
            case 'getProfile':
                $p = $this->profiles->get($uid, $client, $id);

                return $p === null ? SecurityHttp::notFound() : SecurityHttp::json(200, self::profile($p));
            case 'createProfile':
                $format = is_string($in['format'] ?? null) ? ConfigFormat::tryFrom($in['format']) : null;
                foreach (['provider', 'name', 'body'] as $k) {
                    if (!is_string($in[$k] ?? null)) {
                        return SecurityHttp::json(422, ['error' => "$k is required.", 'code' => 'invalid']);
                    }
                }
                if ($format === null || !is_string($in['layer'] ?? \RivetCore\Security\Config\ConfigLayer::CLIENT) || !is_string($in['layer_ref'] ?? '') || (isset($in['schema_version']) && !is_int($in['schema_version']))) {
                    return SecurityHttp::json(422, ['error' => 'format is xml, yaml, json or native; layer and layer_ref are text; schema_version a number.', 'code' => 'invalid']);
                }
                $p = $this->profiles->create($actor, $client, $in['provider'], $in['name'], $format, (string) ($in['layer'] ?? \RivetCore\Security\Config\ConfigLayer::CLIENT), (string) ($in['layer_ref'] ?? ''), $in['body'], (int) ($in['schema_version'] ?? 1));

                return SecurityHttp::json(201, self::profile($p));
            case 'updateProfile':
                if (!is_string($in['body'] ?? null)) {
                    return SecurityHttp::json(422, ['error' => 'body is required.', 'code' => 'invalid']);
                }

                return SecurityHttp::json(200, self::profile($this->profiles->updateBody($actor, $client, $id, $in['body'])));
            case 'deleteProfile':
                return $this->profiles->delete($actor, $client, $id) ? SecurityHttp::json(200, ['deleted' => true]) : SecurityHttp::notFound();
            case 'validateProfile':
                $problems = $this->profiles->validate($actor, $client, $id);

                return SecurityHttp::json(200, ['valid' => $problems === [], 'problems' => $problems]);
            case 'publishProfile':
                $reviewed = $in['content_hash'] ?? null;
                if ($reviewed !== null && (!is_string($reviewed) || preg_match('/^[0-9a-f]{64}$/D', $reviewed) !== 1)) {
                    return SecurityHttp::json(422, ['error' => 'content_hash is the 64 hex characters of the draft you reviewed.', 'code' => 'invalid']);
                }
                $rev = $this->profiles->publish($actor, $client, $id, $reviewed);

                return SecurityHttp::json($rev->unchanged ? 200 : 201, $this->revision($rev, false));
            case 'publishOutcome':
                $o = $this->profiles->publishOutcome($actor, $client, $id, ($req->query['with_hash'] ?? '1') !== '0');

                return SecurityHttp::json(200, ['outcome' => $o, 'approves_by_publishing' => $o === ConfigApprovalService::APPROVED]);
            case 'listRevisions':
                return SecurityHttp::json(200, ['items' => array_map(fn (ConfigRevision $r): array => $this->revision($r, false), $this->profiles->revisions($uid, $client, $id))]);
            case 'revisionQueue':
                $ap = $req->query['approval'] ?? '';
                $page = SecurityHttp::paging($req);
                if ($page === null || !in_array($ap === '' ? 'all' : $ap, ['pending', 'approved', 'rejected', 'all'], true)) {
                    return SecurityHttp::json(422, ['error' => 'approval is pending, approved, rejected or all; limit is 1 to 200; offset is 0 or more.', 'code' => 'invalid']);
                }
                $q = $this->profiles->approvalQueue($uid, $client, $ap === '' || $ap === 'all' ? null : $ap, $page[0], $page[1]);

                return SecurityHttp::json(200, ['client_id' => $client, 'total' => $q['total'], 'limit' => $page[0], 'offset' => $page[1], 'items' => array_map(static fn (array $r): array => [
                    'id' => (int) $r['id'], 'profile_id' => (int) $r['profile_id'], 'profile_name' => $r['profile_name'] === null ? null : (string) $r['profile_name'], 'provider' => (string) $r['provider'],
                    'number' => (int) $r['number'], 'content_hash' => (string) $r['content_hash'], 'created_by' => (int) $r['created_by'], 'created_by_role' => (string) $r['created_by_role'], 'created_at' => (string) $r['created_at'],
                    'approval' => $r['approval_status'] === null ? null : ['status' => (string) $r['approval_status'], 'requested_by' => (int) $r['requested_by'], 'requested_role' => (string) $r['requested_role'],
                        'decided_by' => $r['decided_by'] === null ? null : (int) $r['decided_by'], 'decided_role' => $r['decided_role'] === null ? null : (string) $r['decided_role'],
                        'decided_at' => $r['decided_at'] === null ? null : (string) $r['decided_at'], 'reason' => (string) $r['reason']],
                ], $q['rows'])]);
            case 'listDeployments':
                $st = $req->query['state'] ?? '';
                $page = SecurityHttp::paging($req);
                $want = $st === '' ? null : DeploymentState::tryFrom($st);
                if ($page === null || ($st !== '' && $want === null)) {
                    return SecurityHttp::json(422, ['error' => 'state is a deployment state; limit is 1 to 200; offset is 0 or more.', 'code' => 'invalid']);
                }
                $q = $this->deployments->page($uid, $client, $want, $page[0], $page[1]);

                return SecurityHttp::json(200, ['client_id' => $client, 'total' => $q['total'], 'limit' => $page[0], 'offset' => $page[1], 'items' => array_map(static fn (array $r): array => [
                    'id' => (int) $r['id'], 'client_id' => $client, 'revision_id' => (int) $r['revision_id'], 'revision_hash' => $r['content_hash'] === null ? null : (string) $r['content_hash'],
                    'profile_id' => $r['profile_id'] === null ? null : (int) $r['profile_id'], 'state' => (string) $r['effective_state'], 'rollback_of' => $r['rollback_of'] === null ? null : (int) $r['rollback_of'],
                    'created_by' => (int) $r['created_by'], 'created_at' => (string) $r['created_at'], 'scheduled_at' => $r['scheduled_at'] === null ? null : (string) $r['scheduled_at'],
                    'promoted_at' => $r['promoted_at'] === null ? null : (string) $r['promoted_at'], 'started_at' => $r['started_at'], 'finished_at' => $r['finished_at'], 'updated_at' => (string) $r['updated_at'],
                    'counts' => (object) $r['counts'],
                ], $q['rows'])]);
            case 'getRevision':
                $r = $this->profiles->revision($client, $id);

                return $r === null ? SecurityHttp::notFound() : SecurityHttp::json(200, $this->revision($r, true));
            case 'approve':
            case 'reject':
                if ($this->profiles->revision($client, $id) === null) {
                    return SecurityHttp::notFound();
                }
                $reason = is_string($in['reason'] ?? null) ? $in['reason'] : '';
                $h === 'approve' ? $this->approvals->approve($actor, $client, $id, $reason) : $this->approvals->reject($actor, $client, $id, $reason);

                return SecurityHttp::json(200, $this->revision($this->profiles->revision($client, $id), true));
            case 'createDeployment':
                $rev = $in['revision_id'] ?? null;
                $devices = $in['device_ids'] ?? null;
                $tests = $in['test_device_ids'] ?? [];
                $at = $in['scheduled_at'] ?? null;
                $ints = static fn (mixed $l): bool => is_array($l) && array_is_list($l) && array_filter($l, static fn ($v): bool => !is_int($v) || $v <= 0) === [];
                if (!is_int($rev) || $rev <= 0 || !$ints($devices) || !$ints($tests) || ($at !== null && !is_string($at))) {
                    return SecurityHttp::json(422, ['error' => 'revision_id is a number; device_ids and test_device_ids are lists of device ids; scheduled_at is an RFC 3339 time.', 'code' => 'invalid']);
                }
                $when = null;
                if ($at !== null) {
                    try {
                        $when = new \DateTimeImmutable($at);
                    } catch (\Exception) {
                        return SecurityHttp::json(422, ['error' => 'scheduled_at is not a valid time.', 'code' => 'invalid']);
                    }
                }
                $new = $this->deployments->create($actor, $client, $rev, $devices, $tests, $when);

                return SecurityHttp::json(201, $this->deployment($uid, $client, $new));
            case 'getDeployment':
                return SecurityHttp::json(200, $this->deployment($uid, $client, $id));
            case 'deployment_start':
                $this->deployments->start($actor, $client, $id);
                $this->agent?->dispatchDeployment($client, $id, $uid);   // the signed apply jobs of the devices that are now queued

                return SecurityHttp::json(200, $this->deployment($uid, $client, $id));
            case 'deployment_promote':
                $this->deployments->promote($actor, $client, $id);
                $this->agent?->dispatchDeployment($client, $id, $uid);

                return SecurityHttp::json(200, $this->deployment($uid, $client, $id));
            case 'deployment_cancel':
                $this->deployments->cancel($actor, $client, $id);
                $this->agent?->cancelQueued($client, $id, $uid);

                return SecurityHttp::json(200, $this->deployment($uid, $client, $id));
            case 'deployment_retry':
            case 'deployment_rollback':
                $device = $in['device_id'] ?? null;
                if (!is_int($device) || $device <= 0) {
                    return SecurityHttp::json(422, ['error' => 'device_id is required.', 'code' => 'invalid']);
                }
                if ($h === 'deployment_retry') {
                    $this->deployments->retry($actor, $client, $id, $device);
                    $this->agent?->dispatchDeployment($client, $id, $uid);

                    return SecurityHttp::json(200, $this->deployment($uid, $client, $id));
                }
                $new = $this->deployments->requestRollback($actor, $client, $id, $device);
                $this->agent?->dispatchDeployment($client, $new, $uid);

                return SecurityHttp::json(201, ['rollback_deployment_id' => $new, 'deployment' => $this->deployment($uid, $client, $new)]);
            case 'listDrift':
                $status = isset($req->query['status']) ? $req->query['status'] : ConfigDriftDetector::OPEN;
                if (!in_array($status, [ConfigDriftDetector::OPEN, ConfigDriftDetector::ACCEPTED, ConfigDriftDetector::IGNORED, ConfigDriftDetector::RESOLVED, 'all'], true)) {
                    return SecurityHttp::json(422, ['error' => 'status is open, accepted, ignored, resolved or all.', 'code' => 'invalid']);
                }

                return SecurityHttp::json(200, ['items' => array_map(static fn (array $r): array => ['id' => (int) $r['id'], 'device_id' => (int) $r['device_id'], 'profile_id' => (int) $r['profile_id'], 'revision_id' => (int) $r['revision_id'],
                    'expected_hash' => (string) $r['expected_hash'], 'reported_hash' => (string) $r['reported_hash'], 'status' => (string) $r['status'], 'first_seen' => (string) $r['first_seen'], 'last_seen' => (string) $r['last_seen']],
                    $this->drift->list($uid, $client, $status === 'all' ? null : $status))]);
            case 'resolveDrift':
                $d = $in['decision'] ?? null;
                if (!is_string($d)) {
                    return SecurityHttp::json(422, ['error' => 'decision is accepted or ignored.', 'code' => 'invalid']);
                }
                $this->drift->resolve($actor, $client, $id, $d);

                return SecurityHttp::json(200, ['id' => $id, 'decision' => $d]);
            case 'getPolicy':
                return SecurityHttp::json(200, $this->policy($client));
            case 'setPolicy':
                $cur = $this->approvals->policy($client)->toArray();
                foreach (['needs', 'exempt', 'approvers'] as $k) {
                    if (isset($in[$k]) && (!is_array($in[$k]) || !array_is_list($in[$k]) || array_filter($in[$k], static fn ($v): bool => !is_string($v) || preg_match(ApprovalPolicy::ROLE_RE, $v) !== 1) !== [])) {
                        return SecurityHttp::json(422, ['error' => "$k is a list of role tokens.", 'code' => 'invalid']);
                    }
                }
                if ((isset($in['enabled']) && !is_bool($in['enabled'])) || (isset($in['layers']) && !is_array($in['layers']))) {
                    return SecurityHttp::json(422, ['error' => 'enabled is true or false; layers is an object.', 'code' => 'invalid']);
                }
                $this->approvals->setPolicy($actor, $client, ApprovalPolicy::fromArray(array_merge($cur, array_intersect_key($in, $cur))));

                return SecurityHttp::json(200, $this->policy($client));
        }

        return SecurityHttp::notFound();
    }

    /**
     * `security_config/company/...`: company-wide profiles (owned by client 0), their approval and their rollouts. Only while the host switch is on (404 otherwise)
     * and for a person the access policy answers on the subject `('company', 0)` (403); the department scope of `client_id` does not apply. Profiles, revisions
     * and the approval policy use the same routes and JSON as a department's, with `client_id` 0 and the layer `company`; deployments are rollouts.
     *
     * @param list<string> $r the path after `company`
     */
    private function companyFleet(RmmRequest $req, RmmPrincipal $who, array $r): RmmResponse
    {
        $gate = $this->http->gate($who, self::FEATURES);
        if ($gate !== null) {
            return $gate;
        }
        if ($this->company === null) {
            return SecurityHttp::json(404, ['error' => 'Company-wide configuration is not enabled.', 'code' => 'disabled']);
        }
        $m = strtoupper($req->method);
        $a = $r[0] ?? '';
        $id = SecurityHttp::id($r[1] ?? null);
        $verb = $r[2] ?? null;
        $n = count($r);
        $route = null;
        if ($n === 1 && $a === 'profiles') {
            $route = ['GET' => 'listProfiles', 'POST' => 'createProfile'];
        } elseif ($n === 2 && $a === 'profiles' && $id !== null) {
            $route = ['GET' => 'getProfile', 'PUT' => 'updateProfile', 'PATCH' => 'updateProfile', 'DELETE' => 'deleteProfile'];
        } elseif ($n === 3 && $a === 'profiles' && $id !== null && in_array($verb, ['validate', 'publish', 'publish_outcome', 'revisions'], true)) {
            $route = [$verb === 'publish_outcome' || $verb === 'revisions' ? 'GET' : 'POST' => ['validate' => 'validateProfile', 'publish' => 'publishProfile', 'publish_outcome' => 'publishOutcome', 'revisions' => 'listRevisions'][$verb]];
        } elseif ($n === 1 && $a === 'revisions') {
            $route = ['GET' => 'revisionQueue'];
        } elseif ($n === 2 && $a === 'revisions' && $id !== null) {
            $route = ['GET' => 'getRevision'];
        } elseif ($n === 3 && $a === 'revisions' && $id !== null && ($verb === 'approve' || $verb === 'reject')) {
            $route = ['POST' => $verb];
        } elseif ($n === 1 && $a === 'rollouts') {
            $route = ['POST' => 'createRollout'];
        } elseif ($n === 2 && $a === 'rollouts' && $id !== null) {
            $route = ['GET' => 'rolloutStatus'];
        } elseif ($n === 3 && $a === 'rollouts' && $id !== null && in_array($verb, ['start', 'promote', 'cancel', 'retry', 'rollback', 'remove_test', 'add_test'], true)) {
            $route = ['POST' => 'rollout_' . $verb];
        } elseif ($n === 1 && $a === 'coverage') {
            $route = ['GET' => 'coverage'];
        } elseif ($n === 1 && $a === 'approval_policy') {
            $route = ['GET' => 'getPolicy', 'PUT' => 'setPolicy', 'PATCH' => 'setPolicy'];
        }
        if ($route === null) {
            return SecurityHttp::notFound();
        }
        if (!isset($route[$m])) {
            return SecurityHttp::methodNotAllowed();
        }
        $h = $route[$m];
        // with the host switch off only ending what already runs (cancel a rollout, roll a device back) is answered; everything else is 404, whatever the id
        $endOnly = in_array($h, ['rollout_cancel', 'rollout_rollback'], true);
        if (!$this->company->enabled() && !$endOnly) {
            return SecurityHttp::json(404, ['error' => 'Company-wide configuration is not enabled.', 'code' => 'disabled']);
        }
        $actor = new ConfigActor($who->userId, $this->role($who->userId, 0));
        $ability = match (true) {
            in_array($h, ['createProfile', 'updateProfile', 'deleteProfile', 'validateProfile', 'publishProfile', 'publishOutcome'], true) => SecurityAbility::CONFIG_EDIT,
            $h === 'approve' || $h === 'reject' => SecurityAbility::CONFIG_APPROVE,
            $h === 'createRollout' || str_starts_with($h, 'rollout_') && $h !== 'rolloutStatus' => SecurityAbility::CONFIG_DEPLOY,
            $h === 'setPolicy' => SecurityAbility::MANAGE,
            default => SecurityAbility::VIEW,
        };

        return SecurityHttp::guard(function () use ($h, $ability, $req, $actor, $id, $m, $endOnly): RmmResponse {
            // the company-wide right comes first: before the body is read and before any id is looked up, so a refusal reads the same for an id that exists and one that does not
            $this->profiles->requireCompanyRight($actor->userId, $ability, $endOnly);
            $in = [];
            if ($m !== 'GET' && $m !== 'DELETE') {
                [$in, $bad] = SecurityHttp::body($req);
                if ($bad !== null) {
                    return $bad;
                }
            }

            return $this->handleCompany($h, $req, $actor, $id ?? 0, $in);
        });
    }

    /** @param array<string,mixed> $in */
    private function handleCompany(string $h, RmmRequest $req, ConfigActor $actor, int $id, array $in): RmmResponse
    {
        $uid = $actor->userId;
        $ints = static fn (mixed $l): bool => is_array($l) && array_is_list($l) && array_filter($l, static fn ($v): bool => !is_int($v) || $v <= 0) === [];
        switch ($h) {
            case 'createRollout':
                $rev = $in['revision_id'] ?? null;
                $devices = $in['device_ids'] ?? null;
                $tests = $in['test_device_ids'] ?? [];
                $at = $in['scheduled_at'] ?? null;
                if (!is_int($rev) || $rev <= 0 || !$ints($devices) || !$ints($tests) || ($at !== null && !is_string($at))) {
                    return SecurityHttp::json(422, ['error' => 'revision_id is a number; device_ids and test_device_ids are lists of device ids; scheduled_at is an RFC 3339 time.', 'code' => 'invalid']);
                }
                $when = null;
                if ($at !== null) {
                    try {
                        $when = new \DateTimeImmutable($at);
                    } catch (\Exception) {
                        return SecurityHttp::json(422, ['error' => 'scheduled_at is not a valid time.', 'code' => 'invalid']);
                    }
                }
                $made = $this->deployments->createRollout($actor, $rev, $devices, $tests, $when);

                return SecurityHttp::json(201, $made + ['rollout' => $this->rollout($actor, $made['rollout_id'])]);
            case 'rolloutStatus':
                return SecurityHttp::json(200, $this->rollout($actor, $id));
            case 'rollout_start':
                $this->deployments->startRollout($actor, $id);
                $this->dispatchRollout($actor, $id);

                return SecurityHttp::json(200, $this->rollout($actor, $id));
            case 'rollout_promote':
                $this->deployments->promoteRollout($actor, $id);
                $this->dispatchRollout($actor, $id);

                return SecurityHttp::json(200, $this->rollout($actor, $id));
            case 'rollout_cancel':
                $this->deployments->cancelRollout($actor, $id);
                foreach ($this->deployments->rolloutStatus($actor, $id, true) as $k) {
                    $this->agent?->cancelQueued($k['client_id'], $k['deployment_id'], $uid);
                }

                return SecurityHttp::json(200, $this->rollout($actor, $id, true));
            case 'rollout_retry':
            case 'rollout_rollback':
            case 'rollout_remove_test':
            case 'rollout_add_test':
                $device = $in['device_id'] ?? null;
                if (!is_int($device) || $device <= 0) {
                    return SecurityHttp::json(422, ['error' => 'device_id is required.', 'code' => 'invalid']);
                }
                if ($h === 'rollout_add_test') {
                    $this->deployments->addTestDevice($actor, $id, $device);
                    $this->dispatchRollout($actor, $id);
                } elseif ($h === 'rollout_remove_test') {
                    if (!is_string($in['reason'] ?? null)) {
                        return SecurityHttp::json(422, ['error' => 'reason is required.', 'code' => 'invalid']);
                    }
                    $this->deployments->removeTestDevice($actor, $id, $device, $in['reason']);
                } elseif ($h === 'rollout_retry') {
                    $this->deployments->retryRolloutDevice($actor, $id, $device);
                    $this->dispatchRollout($actor, $id);
                } else {
                    $new = $this->deployments->rollbackRolloutDevice($actor, $id, $device);
                    $this->agent?->dispatchDeployment($new['client_id'], $new['deployment_id'], $uid);   // a rollback is sent even while the switch is off: it undoes

                    return SecurityHttp::json(201, ['rollback_deployment_id' => $new['deployment_id'], 'rollout' => $this->rollout($actor, $id, true)]);
                }

                return SecurityHttp::json(200, $this->rollout($actor, $id));
            case 'coverage':
                $pid = SecurityHttp::id($req->query['profile_id'] ?? null);
                if ($pid === null) {
                    return SecurityHttp::json(422, ['error' => 'profile_id is required.', 'code' => 'invalid']);
                }

                return SecurityHttp::json(200, ['profile_id' => $pid, 'items' => $this->deployments->uncovered($actor, $pid)]);
        }
        if ($h === 'createProfile') {
            $in['layer'] = ConfigLayer::COMPANY;   // a company-wide profile has this layer and no other
            $in['layer_ref'] = '';
        }

        return $this->handle($h, $req, $actor, 0, $id, $in);
    }

    /** @return array<string,mixed> */
    private function rollout(ConfigActor $actor, int $id, bool $evenWhenOff = false): array
    {
        return ['id' => $id, 'deployments' => array_map(static fn (array $k): array => ['client_id' => $k['client_id'], 'deployment_id' => $k['deployment_id'], 'state' => $k['state'], 'counts' => (object) $k['counts']], $this->deployments->rolloutStatus($actor, $id, $evenWhenOff)),
            'open_rollbacks' => $this->deployments->openRollbacks($actor, $id)];
    }

    private function dispatchRollout(ConfigActor $actor, int $id): void
    {
        foreach ($this->deployments->rolloutStatus($actor, $id) as $k) {
            $this->agent?->dispatchDeployment($k['client_id'], $k['deployment_id'], $actor->userId);
        }
    }

    /** @return array<string,mixed> */
    private function policy(int $client): array
    {
        $p = $this->approvals->policy($client)->toArray();
        $p['layers'] = (object) $p['layers'];

        return ['client_id' => $client] + $p;
    }

    /** @return array<string,mixed> */
    private function deployment(int $uid, int $client, int $id): array
    {
        $s = $this->deployments->status($uid, $client, $id);

        return ['id' => $id, 'client_id' => $client, 'state' => $s['state']->value, 'counts' => (object) $s['counts'], 'devices' => $this->deployments->devices($uid, $client, $id)];
    }

    /** @return array<string,mixed> */
    private function revision(ConfigRevision $r, bool $withBody): array
    {
        $a = $this->approvals->record($r->clientId, $r->id);
        $out = ['id' => $r->id, 'client_id' => $r->clientId, 'profile_id' => $r->profileId, 'number' => $r->number, 'provider' => $r->provider, 'schema_version' => $r->schemaVersion, 'format' => $r->format->value,
            'layer' => $r->layer, 'layer_ref' => $r->layerRef, 'content_hash' => $r->contentHash, 'created_by' => $r->createdBy, 'created_by_role' => $r->createdByRole, 'created_at' => $r->createdAt,
            'unchanged' => $r->unchanged, 'approval' => $a, 'deployable' => $this->approvals->isDeployable($r->clientId, $r->id)];
        if ($withBody) {
            $out['body'] = $r->body;
        }

        return $out;
    }

    /** @return array<string,mixed> */
    private static function profile(ConfigProfile $p): array
    {
        return ['id' => $p->id, 'client_id' => $p->clientId, 'provider' => $p->provider, 'name' => $p->name, 'schema_version' => $p->schemaVersion, 'format' => $p->format->value, 'layer' => $p->layer,
            'layer_ref' => $p->layerRef, 'body' => $p->body, 'content_hash' => $p->contentHash(), 'status' => $p->status, 'updated_by' => $p->updatedBy, 'updated_at' => $p->updatedAt];
    }
}
