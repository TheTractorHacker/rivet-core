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
 * Fail closed: a policy table that cannot be read gives the strictest mode (`chain`) and no self-approval; without the device state (a module built without it)
 * no device supports a non-system context.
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

    /** Null when the user may run a script in the context on the client (0 = the role-level question), otherwise the reason (safe to show). */
    public function runDenial(int $userId, string $context, int $clientId): ?string
    {
        $ability = ExecutionContext::ability($context);
        if ($ability === null) {
            return 'Unknown execution context.';
        }

        return $this->authz->check($userId, $ability, $clientId);
    }

    /**
     * The approval mode of a context across the clients a run reaches: `chain` for System; for the others the strictest of each client's mode (its own row,
     * else the instance default, else `none`).
     *
     * @param list<int> $clientIds
     */
    public function mode(string $context, array $clientIds): string
    {
        if ($context === ExecutionContext::SYSTEM || !ExecutionContext::valid($context)) {
            return ApprovalChain::MODE_CHAIN;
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
                $mode = ApprovalChain::stricter($mode, $row[$column] ?? $default);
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
        $admin = $this->isAdmin($userId, $clientIds);
        $final = $admin || $this->finalDenial($userId, $clientIds) === null;
        $p = ApprovalChain::plan($mode, $flagged, $final, $admin, $mode === ApprovalChain::MODE_CHAIN && $admin && $this->allowAdminSelfApproval());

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
