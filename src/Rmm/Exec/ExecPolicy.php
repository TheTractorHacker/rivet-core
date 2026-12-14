<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Exec;

use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmAuthorizer;
use RivetCore\Rmm\Device\DeviceState;

/**
 * The decisions of the execution contexts that are not the job queue's: may this user run a script in this context on this client, which approvals does the
 * run need ({@see ApprovalChain}), may this user give a final approval, does this device's agent announce the context.
 *
 * COMPATIBILITY SWITCH `exec_approval_enforcement` (instance row of `rmm_exec_policy`, default OFF for every install, new ones included; {@see enforced()}).
 * While it is off a System run is decided exactly as before 1.0.0: it needs no context ability (`rmm.script.run_system` is never asked) and no approval chain;
 * only the triggers of before (a script flagged `requires_approval`, a run over the bulk threshold) ask one other person with `rmm.job.approve`, and nobody needs
 * `rmm.script.approve_final`. While it is on, System runs need `rmm.script.run_system` and the chain of {@see ApprovalChain}. Restricted and Current User are
 * new, so their abilities and their per-client policy apply in both cases (no caller of before can ask for them).
 *
 * Fail closed: a policy table that cannot be read gives the strictest mode (`chain`), enforcement ON and no self-approval; without the device state (a module
 * built without it) no device supports a non-system context. A module built without the policy store (no table to read) keeps the rules of before 1.0.0.
 *
 * @api
 */
final class ExecPolicy
{
    public function __construct(
        private readonly RmmAuthorizer $authz,
        private readonly ?ExecPolicyStore $store = null,
        private readonly ?DeviceState $deviceState = null,
    ) {
    }

    /**
     * Is the System approval chain enforced (`exec_approval_enforcement`)? Off when the instance row or the column is missing (nobody turned it on), on when the
     * table cannot be read at all (fail closed), off without a store.
     */
    public function enforced(): bool
    {
        if ($this->store === null) {
            return false;
        }
        try {
            return (bool) ($this->store->row(0)['exec_approval_enforcement'] ?? false);
        } catch (\Throwable) {
            return true;
        }
    }

    /**
     * The ability a script run in a VALID context needs besides its run grant (`rmm.job.run_saved` / `rmm.job.run_script`), or null when it needs none: the
     * System context while {@see enforced()} is off (the rules of before 1.0.0). Check {@see ExecutionContext::valid()} first.
     */
    public function contextAbility(string $context): ?string
    {
        if ($context === ExecutionContext::SYSTEM && !$this->enforced()) {
            return null;
        }

        return ExecutionContext::ability($context);
    }

    /** Null when the user may run a script in the context on the client (0 = the role-level question), otherwise the reason (safe to show). */
    public function runDenial(int $userId, string $context, int $clientId): ?string
    {
        if (!ExecutionContext::valid($context)) {
            return 'Unknown execution context.';
        }
        $ability = $this->contextAbility($context);

        return $ability === null ? null : $this->authz->check($userId, $ability, $clientId);
    }

    /**
     * The approval mode of a context across the clients a run reaches: for System `chain` while {@see enforced()}, else `none` (only the run's own triggers ask
     * for an approval, as before 1.0.0); for the others the strictest of each client's mode (its own row, else the instance default, else `none`).
     *
     * @param list<int> $clientIds
     */
    public function mode(string $context, array $clientIds): string
    {
        if (!ExecutionContext::valid($context)) {
            return ApprovalChain::MODE_CHAIN;
        }
        if ($context === ExecutionContext::SYSTEM) {
            return $this->enforced() ? ApprovalChain::MODE_CHAIN : ApprovalChain::MODE_NONE;
        }
        $column = $context === ExecutionContext::RESTRICTED ? 'restricted_approval' : 'current_user_approval';
        if ($this->store === null) {
            return ApprovalChain::MODE_NONE;
        }
        try {
            $instance = $this->store->row(0);
            $default = $instance[$column] ?? ApprovalChain::MODE_NONE;
            $mode = $clientIds === [] ? $default : ApprovalChain::MODE_NONE;
            foreach (array_unique($clientIds) as $c) {
                $row = $c > 0 ? $this->store->row($c) : null;
                // A client row can raise the instance default, never lower it (EXECUTION_CONTEXTS.md ruling 4): a client-limited administrator cannot undo the floor.
                $mode = ApprovalChain::stricter($mode, ApprovalChain::stricter($row[$column] ?? $default, $default));
            }
        } catch (\Throwable) {
            return ApprovalChain::MODE_CHAIN;   // fail closed
        }

        return in_array($mode, ApprovalChain::MODES, true) ? $mode : ApprovalChain::MODE_CHAIN;
    }

    public function allowAdminSelfApproval(): bool
    {
        try {
            return (bool) ($this->store?->row(0)['allow_admin_self_approval'] ?? false);
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * Is the user an administrator (`rmm.admin`) for every client of the run (none = the role-level question)?
     *
     * @param list<int> $clientIds
     */
    public function isAdmin(int $userId, array $clientIds): bool
    {
        foreach ($clientIds === [] ? [0] : array_unique($clientIds) as $c) {
            if (!$this->authz->allowed($userId, RmmAbility::ADMIN, $c)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Null when the user may give a FINAL approval for every client of the run (an administrator, or `rmm.script.approve_final`), otherwise the reason.
     *
     * @param list<int> $clientIds
     */
    public function finalDenial(int $userId, array $clientIds): ?string
    {
        foreach ($clientIds === [] ? [0] : array_unique($clientIds) as $c) {
            if ($this->authz->allowed($userId, RmmAbility::ADMIN, $c)) {
                continue;
            }
            $why = $this->authz->check($userId, RmmAbility::SCRIPT_APPROVE_FINAL, $c);
            if ($why !== null) {
                return $why;
            }
        }

        return null;
    }

    /**
     * The approvals a run needs.
     *
     * @param list<int> $clientIds the clients the run reaches
     * @param bool $flagged the run's own triggers: a script flagged `requires_approval`, more devices than the bulk threshold
     * @return array{stages:list<string>,self_approved:bool,mode:string,requester_final:bool,requester_admin:bool}
     */
    public function plan(int $userId, string $context, array $clientIds, bool $flagged): array
    {
        $mode = $this->mode($context, $clientIds);
        if ($mode !== ApprovalChain::MODE_CHAIN) {
            // No final stage to plan: the requester's status is not asked (with enforcement off a System run never asks the policy about the new abilities).
            return ApprovalChain::plan($mode, $flagged, false, false, false) + ['mode' => $mode, 'requester_final' => false, 'requester_admin' => false];
        }
        $admin = $this->isAdmin($userId, $clientIds);
        $final = $admin || $this->finalDenial($userId, $clientIds) === null;
        $p = ApprovalChain::plan($mode, $flagged, $final, $admin, $admin && $this->allowAdminSelfApproval());

        return $p + ['mode' => $mode, 'requester_final' => $final, 'requester_admin' => $admin];
    }

    /** Does the device's agent announce the context? `system` always; the others only with the device state and the strict capability. */
    public function deviceSupports(int $deviceId, string $context): bool
    {
        if ($context === ExecutionContext::SYSTEM) {
            return true;
        }
        if ($this->deviceState === null) {
            return false;
        }

        return ExecutionContext::deviceSupports(DeviceState::capabilitiesOf($this->deviceState->get($deviceId)), $context);
    }
}
