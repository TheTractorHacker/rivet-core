<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityAccess;
use RivetCore\Security\SecurityAudit;

/**
 * Approval of published revisions. The rule (decided by the maintainer): a super admin's revision needs no second approval, a technician's needs one from a
 * super admin or a manager; both the need and the approving roles come from the client's {@see ApprovalPolicy}, which is configurable. On top of that policy:
 * the author never approves their own revision, an approver needs the `config.approve` ability, and a decision is made once.
 *
 * @api
 */
final class ConfigApprovalService
{
    public const PENDING = 'pending';
    public const APPROVED = 'approved';
    public const REJECTED = 'rejected';
    public const NOT_REQUIRED = 'not_required';

    private readonly SecurityAccess $access;
    private readonly ConfigGate $gate;

    public function __construct(
        private readonly Sql $sql,
        ?ConfigGate $gate = null,
        private readonly SecurityAudit $audit = new SecurityAudit(),
        ?AccessPolicyInterface $policy = null,
    ) {
        $this->gate = $gate ?? ConfigGate::closed();
        $this->access = new SecurityAccess($policy);
    }

    public function policy(int $clientId): ApprovalPolicy
    {
        $raw = $this->sql->val("SELECT value_json FROM security_config_setting WHERE client_id = ? AND name = 'approval_policy'", [$clientId]);
        $a = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($a)) {
            return new ApprovalPolicy();
        }
        try {
            return ApprovalPolicy::fromArray($a);
        } catch (\InvalidArgumentException) {
            return new ApprovalPolicy();   // a damaged row falls back to the strict default, never to "no approval"
        }
    }

    /**
     * Changing who needs and who gives approval is a management act (`security.manage`) and is audited. The actor also has to stand outside the rule it is
     * changing: a role the current policy makes wait for approval (and that is not an approver) can not rewrite that rule, otherwise it could simply switch
     * the approval off for itself.
     *
     * @throws \LogicException
     */
    public function setPolicy(ConfigActor $actor, int $clientId, ApprovalPolicy $p): void
    {
        $this->gate->require();
        $this->access->require($actor->userId, SecurityAbility::MANAGE, $clientId);
        $current = $this->policy($clientId);
        foreach (array_unique(array_merge([ConfigLayer::CLIENT], array_keys($current->layers), array_keys($p->layers))) as $layer) {
            if ($current->needsApproval($actor->role, (string) $layer) && !$current->mayApprove($actor->role, (string) $layer)) {
                throw new \LogicException('A role whose own changes need approval may not change the approval policy.');
            }
        }
        $now = $this->sql->utcNow();
        $this->sql->run(
            "INSERT INTO security_config_setting (client_id, name, value_json, updated_by, updated_at) VALUES (?, 'approval_policy', ?, ?, ?) ON DUPLICATE KEY UPDATE value_json = VALUES(value_json), updated_by = VALUES(updated_by), updated_at = VALUES(updated_at)",
            [$clientId, json_encode($p->toArray(), JSON_THROW_ON_ERROR), $actor->userId, $now]
        );
        $this->audit->record(ConfigAudit::APPROVAL_POLICY_CHANGED, $actor->userId, 'security_config_setting', $clientId, 'Approval policy changed.', ['client_id' => $clientId, 'enabled' => $p->enabled, 'role' => $actor->role]);
    }

    /**
     * Opens the approval record of a freshly published revision according to the author's role. Called by {@see ConfigProfileStore::publish()} in its transaction.
     *
     * @internal
     */
    public function open(ConfigActor $author, ConfigRevision $rev): string
    {
        $status = $this->policy($rev->clientId)->needsApproval($author->role, $rev->layer) ? self::PENDING : self::NOT_REQUIRED;
        $this->sql->run(
            'INSERT INTO security_config_approval (client_id, revision_id, status, requested_by, requested_role, created_at) VALUES (?, ?, ?, ?, ?, ?)',
            [$rev->clientId, $rev->id, $status, $author->userId, $author->role, $this->sql->utcNow()]
        );
        if ($status === self::PENDING) {
            $this->audit->record(ConfigAudit::APPROVAL_REQUESTED, $author->userId, 'security_config_revision', $rev->id, 'Approval requested.', ['client_id' => $rev->clientId, 'revision' => $rev->id, 'role' => $author->role]);
        }

        return $status;
    }

    /** @return array{status:string,requested_by:int,requested_role:string,decided_by:?int,decided_role:?string,reason:string}|null */
    public function record(int $clientId, int $revisionId): ?array
    {
        $r = $this->sql->one('SELECT status, requested_by, requested_role, decided_by, decided_role, reason FROM security_config_approval WHERE client_id = ? AND revision_id = ?', [$clientId, $revisionId]);

        return $r === null ? null : ['status' => (string) $r['status'], 'requested_by' => (int) $r['requested_by'], 'requested_role' => (string) $r['requested_role'],
            'decided_by' => $r['decided_by'] === null ? null : (int) $r['decided_by'], 'decided_role' => $r['decided_role'] === null ? null : (string) $r['decided_role'], 'reason' => (string) $r['reason']];
    }

    /** True when the revision may be deployed: approved, or approval was not required of its author. A revision without a record is not deployable. */
    public function isDeployable(int $clientId, int $revisionId): bool
    {
        $r = $this->record($clientId, $revisionId);

        return $r !== null && in_array($r['status'], [self::APPROVED, self::NOT_REQUIRED], true);
    }

    public function approve(ConfigActor $actor, int $clientId, int $revisionId, string $reason = ''): void
    {
        $this->decide($actor, $clientId, $revisionId, self::APPROVED, $reason);
    }

    public function reject(ConfigActor $actor, int $clientId, int $revisionId, string $reason = ''): void
    {
        $this->decide($actor, $clientId, $revisionId, self::REJECTED, $reason);
    }

    private function decide(ConfigActor $actor, int $clientId, int $revisionId, string $to, string $reason): void
    {
        $this->gate->require();
        $this->access->require($actor->userId, SecurityAbility::CONFIG_APPROVE, $clientId);
        $rev = $this->sql->one('SELECT layer FROM security_config_revision WHERE client_id = ? AND id = ?', [$clientId, $revisionId]);
        $rec = $this->record($clientId, $revisionId);
        if ($rev === null || $rec === null) {
            throw new \InvalidArgumentException('No such revision for this client.');
        }
        if ($rec['status'] !== self::PENDING) {
            throw new \LogicException('This revision is not waiting for a decision (' . $rec['status'] . ').');
        }
        if ($rec['requested_by'] === $actor->userId) {
            throw new \LogicException('Nobody approves or rejects their own revision.');
        }
        if (!$this->policy($clientId)->mayApprove($actor->role, (string) $rev['layer'])) {
            throw new \LogicException('The role ' . $actor->role . ' may not decide on this revision.');
        }
        $n = $this->sql->run(
            "UPDATE security_config_approval SET status = ?, decided_by = ?, decided_role = ?, reason = ?, decided_at = ? WHERE client_id = ? AND revision_id = ? AND status = 'pending'",
            [$to, $actor->userId, $actor->role, mb_substr($reason, 0, 300), $this->sql->utcNow(), $clientId, $revisionId]
        );
        if ($n !== 1) {
            throw new \LogicException('This revision was decided meanwhile.');
        }
        $this->audit->record($to === self::APPROVED ? ConfigAudit::APPROVAL_APPROVED : ConfigAudit::APPROVAL_REJECTED, $actor->userId, 'security_config_revision', $revisionId,
            'Revision ' . $to . '.', ['client_id' => $clientId, 'revision' => $revisionId, 'role' => $actor->role, 'author' => $rec['requested_by']]);
    }
}
