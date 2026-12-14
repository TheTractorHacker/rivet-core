<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Exec;

use RivetCore\Rmm\Support\Sql;

/**
 * The approval policy of the Restricted and Current User contexts (table `rmm_exec_policy`, migration 0056): one row per client that overrides the instance
 * default (client 0), and the instance switches `allow_admin_self_approval` and `exec_approval_enforcement`. Reads never create anything; a mode column that is
 * NULL inherits the instance default; no instance row (or no `exec_approval_enforcement` column) reads as `none` / `none` / off / off.
 *
 * The setter validates and returns false on a refused value; it does not check who is asking and does not audit: change the policy through
 * {@see ExecPolicySettingsService}.
 *
 * @api
 */
final class ExecPolicyStore
{
    public function __construct(private readonly Sql $sql)
    {
    }

    /**
     * The stored row of one client (0 = the instance default), or null.
     *
     * @return array{restricted_approval:?string,current_user_approval:?string,allow_admin_self_approval:bool,exec_approval_enforcement:bool,updated_by:int,updated_at:?string}|null
     */
    public function row(int $clientId): ?array
    {
        $r = $this->sql->one('SELECT * FROM rmm_exec_policy WHERE client_id = ?', [$clientId]);
        if ($r === null) {
            return null;
        }

        return ['restricted_approval' => $r['restricted_approval'] === null ? null : (string) $r['restricted_approval'],
            'current_user_approval' => $r['current_user_approval'] === null ? null : (string) $r['current_user_approval'],
            'allow_admin_self_approval' => (int) $r['allow_admin_self_approval'] === 1, 'exec_approval_enforcement' => (int) ($r['exec_approval_enforcement'] ?? 0) === 1, 'updated_by' => (int) $r['updated_by'],
            'updated_at' => $r['updated_at'] === null ? null : Sql::iso((string) $r['updated_at'])];
    }

    /** @return list<array{client_id:int,restricted_approval:?string,current_user_approval:?string}> every client that has its own row (not the instance row) */
    public function clients(): array
    {
        $out = [];
        foreach ($this->sql->all('SELECT client_id, restricted_approval, current_user_approval FROM rmm_exec_policy WHERE client_id > 0 ORDER BY client_id') as $r) {
            $out[] = ['client_id' => (int) $r['client_id'], 'restricted_approval' => $r['restricted_approval'] === null ? null : (string) $r['restricted_approval'],
                'current_user_approval' => $r['current_user_approval'] === null ? null : (string) $r['current_user_approval']];
        }

        return $out;
    }

    /**
     * Write the modes of one client (0 = the instance default; null = inherit, which for the instance means keep the stored mode, `none` when there is none) and, for the instance row only, the
     * self-approval switch and the approval-enforcement switch (null = leave it). @internal no caller check, no audit: use {@see ExecPolicySettingsService}.
     */
    public function set(int $clientId, ?string $restricted, ?string $currentUser, ?bool $allowAdminSelfApproval, int $userId, ?bool $execApprovalEnforcement = null): bool
    {
        if ($clientId < 0 || ($restricted !== null && !in_array($restricted, ApprovalChain::MODES, true)) || ($currentUser !== null && !in_array($currentUser, ApprovalChain::MODES, true))
            || ($clientId > 0 && ($allowAdminSelfApproval !== null || $execApprovalEnforcement !== null))) {
            return false;
        }
        if ($clientId === 0) {
            // An absent mode keeps the stored one (a PUT that only flips a switch must not lower the modes); `none` is the explicit way down.
            $current = $this->row(0);
            $restricted ??= $current['restricted_approval'] ?? ApprovalChain::MODE_NONE;
            $currentUser ??= $current['current_user_approval'] ?? ApprovalChain::MODE_NONE;
        } elseif ($restricted === null && $currentUser === null) {
            $this->sql->run('DELETE FROM rmm_exec_policy WHERE client_id = ?', [$clientId]);

            return true;
        }
        $instance = $clientId === 0 ? $this->row(0) : null;
        $self = $clientId === 0 ? ($allowAdminSelfApproval ?? ($instance['allow_admin_self_approval'] ?? false)) : false;
        $enforce = $clientId === 0 ? ($execApprovalEnforcement ?? ($instance['exec_approval_enforcement'] ?? false)) : false;
        $this->sql->run('INSERT INTO rmm_exec_policy (client_id, restricted_approval, current_user_approval, allow_admin_self_approval, updated_by, updated_at, exec_approval_enforcement) VALUES (?, ?, ?, ?, ?, ?, ?) '
            . 'ON DUPLICATE KEY UPDATE restricted_approval = VALUES(restricted_approval), current_user_approval = VALUES(current_user_approval), '
            . 'allow_admin_self_approval = VALUES(allow_admin_self_approval), updated_by = VALUES(updated_by), updated_at = VALUES(updated_at), exec_approval_enforcement = VALUES(exec_approval_enforcement)',
            [$clientId, $restricted, $currentUser, $self ? 1 : 0, $userId, $this->sql->utcNow(), $enforce ? 1 : 0]);

        return true;
    }
}
