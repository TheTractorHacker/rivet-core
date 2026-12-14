<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Exec;

use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmAuthorizer;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Technician\ActionResult;

/**
 * The only supported way to read and change the approval policy of the execution contexts ({@see ExecPolicyStore}). It requires `rmm.admin`; the instance
 * default and the instance switches (`allow_admin_self_approval`, `exec_approval_enforcement`) also need an administrator whose access is not limited to some
 * clients (they apply to every client), a client's row an administrator who can access that client. Each change writes ONE audit event naming the
 * administrator with the old and the new values BEFORE it changes anything (no event, no change); a refused change is audited as a denial.
 *
 * The System context has no per-client mode: `exec_approval_enforcement` (default off) decides whether it needs its approval chain ({@see ExecPolicy}).
 *
 * @api
 */
final class ExecPolicySettingsService
{
    /** `system_approval` of {@see get()} while `exec_approval_enforcement` is off: the approval rules of before 1.0.0. */
    public const SYSTEM_LEGACY = 'legacy';

    public function __construct(
        private readonly RmmAuthorizer $authz,
        private readonly ExecPolicyStore $store,
        private readonly ExecAudit $audit,
    ) {
    }

    /** The instance default, the self-approval switch and the client rows the caller may see. */
    public function get(RmmPrincipal $who): ActionResult
    {
        $denied = $this->authz->check($who->userId, RmmAbility::ADMIN, 0, false);
        if ($denied !== null) {
            return ActionResult::fail(403, 'forbidden', $denied);
        }
        $i = $this->store->row(0);
        $visible = $this->authz->visibleClientIds($who->userId);
        $clients = array_values(array_filter($this->store->clients(), static fn (array $c): bool => $visible === null || in_array($c['client_id'], $visible, true)));

        $enforced = $i['exec_approval_enforcement'] ?? false;

        // system_approval: `chain` while enforced, `legacy` (the rules of before 1.0.0: only a flagged script or a bulk run asks one other person) while not
        return ActionResult::ok('ok', 200, 'ok', ['policy' => ['system_approval' => $enforced ? ApprovalChain::MODE_CHAIN : self::SYSTEM_LEGACY, 'exec_approval_enforcement' => $enforced,
            'restricted_approval' => $i['restricted_approval'] ?? ApprovalChain::MODE_NONE, 'current_user_approval' => $i['current_user_approval'] ?? ApprovalChain::MODE_NONE,
            'allow_admin_self_approval' => $i['allow_admin_self_approval'] ?? false, 'clients' => $clients]]);
    }

    /**
     * Change the modes of one client (`$clientId` > 0; a null mode inherits the instance default, both null remove the row) or of the instance (`$clientId` 0,
     * then `$allowAdminSelfApproval` and `$execApprovalEnforcement` may be given too; null leaves a switch as it is). `$keep` names the modes (`restricted`,
     * `current_user`) the caller did NOT send: on a client row they keep their stored value instead of reverting to inherit (a null that was sent still inherits).
     *
     * @param list<string> $keep
     */
    public function set(RmmPrincipal $who, int $clientId, ?string $restricted, ?string $currentUser, ?bool $allowAdminSelfApproval = null, ?bool $execApprovalEnforcement = null, array $keep = []): ActionResult
    {
        $denied = $this->authz->check($who->userId, RmmAbility::ADMIN, $clientId > 0 ? $clientId : 0, false);
        if ($denied === null && $clientId === 0 && $this->authz->visibleClientIds($who->userId) !== null) {
            $denied = 'The instance policy applies to every client; ask an administrator whose access is not limited to some clients.';
        }
        if ($denied === null && $clientId > 0 && !$this->authz->clientOk($who->userId, $clientId)) {
            $denied = $this->authz->noClientAccess();
        }
        if ($denied !== null) {
            $this->audit->event('policy_denied', 'Execution Policy Denied', $this->label($who) . " was denied a change of the execution-context approval policy (client $clientId): $denied", $who->userId, $clientId, 0, 'rmm_exec_policy', $clientId,
                ['reason' => 'forbidden']);

            return ActionResult::fail(403, 'forbidden', $denied);
        }
        if ($clientId < 0 || ($restricted !== null && !in_array($restricted, ApprovalChain::MODES, true)) || ($currentUser !== null && !in_array($currentUser, ApprovalChain::MODES, true))
            || ($clientId > 0 && ($allowAdminSelfApproval !== null || $execApprovalEnforcement !== null))) {
            return ActionResult::fail(422, 'invalid', 'A mode is none, second or chain (or null to inherit); allow_admin_self_approval and exec_approval_enforcement are instance settings.');
        }
        $old = $this->store->row($clientId);
        if ($clientId > 0) {
            $restricted ??= in_array('restricted', $keep, true) ? ($old['restricted_approval'] ?? null) : null;
            $currentUser ??= in_array('current_user', $keep, true) ? ($old['current_user_approval'] ?? null) : null;
        }
        $new = ['restricted_approval' => $clientId === 0 ? ($restricted ?? $old['restricted_approval'] ?? ApprovalChain::MODE_NONE) : $restricted, 'current_user_approval' => $clientId === 0 ? ($currentUser ?? $old['current_user_approval'] ?? ApprovalChain::MODE_NONE) : $currentUser,
            'allow_admin_self_approval' => $clientId === 0 ? ($allowAdminSelfApproval ?? ($old['allow_admin_self_approval'] ?? false)) : false,
            'exec_approval_enforcement' => $clientId === 0 ? ($execApprovalEnforcement ?? ($old['exec_approval_enforcement'] ?? false)) : false];
        $was = ['restricted_approval' => $old['restricted_approval'] ?? null, 'current_user_approval' => $old['current_user_approval'] ?? null, 'allow_admin_self_approval' => $old['allow_admin_self_approval'] ?? false,
            'exec_approval_enforcement' => $old['exec_approval_enforcement'] ?? false];
        $flip = $was['exec_approval_enforcement'] !== $new['exec_approval_enforcement'];
        // The audit event comes first and is not caught: no event, no change. Turning the System approval chain on or off is named in the event's action.
        $this->audit->event('policy_changed', $flip ? ($new['exec_approval_enforcement'] ? 'Execution Approval Enforcement Enabled' : 'Execution Approval Enforcement Disabled') : 'Execution Policy Changed',
            $this->label($who) . " changed the execution-context approval policy (client $clientId): " . (string) json_encode($was) . ' -> ' . (string) json_encode($new),
            $who->userId, $clientId, 0, 'rmm_exec_policy', $clientId, ['old' => $was, 'new' => $new, 'enforcement_changed' => $flip]);
        if (!$this->store->set($clientId, $restricted, $currentUser, $clientId === 0 ? $allowAdminSelfApproval : null, $who->userId, $clientId === 0 ? $execApprovalEnforcement : null)) {
            return ActionResult::fail(422, 'invalid', 'The value was not accepted.');
        }

        return ActionResult::ok('Saved.', 200, 'saved', ['client_id' => $clientId, 'old' => $was, 'new' => $new]);
    }

    private function label(RmmPrincipal $who): string
    {
        $n = trim((string) preg_replace('/[^\p{L}\p{N} ._@-]/u', '', $who->userName));

        return 'user ' . $who->userId . ' (' . ($n === '' ? 'unnamed' : mb_substr($n, 0, 60)) . ')';
    }
}
