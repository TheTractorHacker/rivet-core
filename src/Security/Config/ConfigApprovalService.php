<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

use RivetCore\Contracts\AccessDenied;
use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\SecurityAbility;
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

    private readonly ConfigAccess $access;
    private readonly ConfigGate $gate;

    public function __construct(
        private readonly Sql $sql,
        ?ConfigGate $gate = null,
        private readonly SecurityAudit $audit = new SecurityAudit(),
        ?AccessPolicyInterface $policy = null,
        private readonly ?ConfigCompanyScope $company = null,
    ) {
        $this->gate = $gate ?? ConfigGate::closed();
        $this->access = new ConfigAccess($policy, $company);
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
     * Changing who needs and who gives approval is a management act (`security.manage`) and is audited, and only a super admin does it: any other role
     * (a manager included, who may approve) could otherwise switch off, or loosen, the approval of its own and everybody else's changes. This can not lock an
     * installation out: the check looks at the actor's role and never at the policy being changed, so a super admin can always change it again, whatever it
     * says (nobody exempt, nobody approving, a layer that shuts everything).
     *
     * @throws \LogicException
     */
    public function setPolicy(ConfigActor $actor, int $clientId, ApprovalPolicy $p): void
    {
        $this->gate->require();
        $this->access->require($actor->userId, SecurityAbility::MANAGE, $clientId);
        if ($actor->role !== ApprovalPolicy::SUPER_ADMIN) {
            throw new \LogicException('Only a super admin may change the approval policy.');
        }
        $now = $this->sql->utcNow();
        $this->sql->run(
            "INSERT INTO security_config_setting (client_id, name, value_json, updated_by, updated_at) VALUES (?, 'approval_policy', ?, ?, ?) ON DUPLICATE KEY UPDATE value_json = VALUES(value_json), updated_by = VALUES(updated_by), updated_at = VALUES(updated_at)",
            [$clientId, json_encode($p->toArray(), JSON_THROW_ON_ERROR), $actor->userId, $now]
        );
        $this->audit->record(ConfigAudit::APPROVAL_POLICY_CHANGED, $actor->userId, 'security_config_setting', $clientId, 'Approval policy changed.', ['client_id' => $clientId, 'enabled' => $p->enabled, 'role' => $actor->role]);
    }

    /**
     * What happens to a revision when `$author` publishes it: {@see NOT_REQUIRED}, {@see PENDING} or {@see APPROVED} (the publish is itself the approval).
     *
     * Approval is needed (the policy of the layer being on) when the publisher's role OR the role of ANY editor needs it, or when the writers are not known well
     * enough: somebody else wrote it and the publisher did not say what they reviewed (`$reviewed` false), or a writer was never recorded (user 0).
     *
     * Publishing counts as the approval when it is needed and the publisher reviewed the very content (`$reviewed`: they sent the matching hash), their role may
     * approve under the policy and they hold `config.approve`, and they wrote no part of it: they are not among `$editors` (everybody back to the last approved
     * revision) and no writer is unrecorded. So a technician's change is approved by the super admin or manager who looked at exactly that and published it, nobody
     * approves their own work, and without the hash it never counts.
     *
     * @param list<ConfigEditor> $editors everybody who wrote the content since the last approved revision
     * @return array{0:string,1:bool} the status and whether the writers were not known well enough (forced)
     */
    public function outcome(ConfigActor $author, string $layer, int $clientId, array $editors, bool $reviewed): array
    {
        $policy = $this->policy($clientId);
        $needs = $policy->needsApproval($author->role, $layer);
        foreach ($editors as $e) {
            $needs = $needs || $policy->needsApproval($e->role, $layer);
        }
        $others = array_filter($editors, static fn (ConfigEditor $e): bool => $e->userId !== $author->userId);
        $unknown = array_filter($editors, static fn (ConfigEditor $e): bool => $e->isUnknown()) !== [];   // a writer not recorded, or recorded without a known role
        $forced = $unknown || (!$reviewed && $others !== []);
        $needs = $needs || ($forced && $policy->forLayer($layer)->enabled);
        if (!$needs) {
            return [self::NOT_REQUIRED, $forced];
        }
        $wrote = array_filter($editors, static fn (ConfigEditor $e): bool => $e->userId === $author->userId) !== [];
        if ($reviewed && !$unknown && !$wrote && $policy->mayApprove($author->role, $layer) && $this->mayDecide($author, $clientId)) {
            return [self::APPROVED, $forced];
        }

        return [self::PENDING, $forced];
    }

    /**
     * Publishing the body of a revision that is still waiting: when the publisher qualifies as {@see outcome()} says (matching hash, may approve, wrote no part),
     * the pending revision is approved by that publish, as a real decision by the publisher, audited as approved by publishing. Otherwise nothing changes.
     *
     * @param list<ConfigEditor> $editors everybody who wrote the content since the last approved revision
     * @internal
     */
    public function approvePendingByPublishing(ConfigActor $author, ConfigRevision $rev, array $editors, bool $reviewed): bool
    {
        $rec = $this->record($rev->clientId, $rev->id);
        if ($rec === null || $rec['status'] !== self::PENDING || !$this->profileExists($rev->clientId, $rev->id)) {
            return false;
        }
        if ($this->outcome($author, $rev->layer, $rev->clientId, $editors, $reviewed)[0] !== self::APPROVED) {
            return false;
        }
        $n = $this->sql->run(
            "UPDATE security_config_approval SET status = 'approved', decided_by = ?, decided_role = ?, reason = ?, decided_at = ? WHERE client_id = ? AND revision_id = ? AND status = 'pending'",
            [$author->userId, $author->role, 'Approved by publishing.', $this->sql->utcNow(), $rev->clientId, $rev->id]
        );
        if ($n !== 1) {
            return false;
        }
        $this->audit->record(ConfigAudit::APPROVAL_APPROVED, $author->userId, 'security_config_revision', $rev->id, 'Revision approved by publishing.', ['client_id' => $rev->clientId, 'revision' => $rev->id, 'role' => $author->role, 'author' => $rec['requested_by'], 'by_publishing' => true, 'editors' => count($editors)]);

        return true;
    }

    private function mayDecide(ConfigActor $actor, int $clientId): bool
    {
        try {
            $this->access->require($actor->userId, SecurityAbility::CONFIG_APPROVE, $clientId);

            return true;
        } catch (AccessDenied) {
            return false;
        }
    }

    /**
     * Opens the approval record of a freshly published revision, as {@see outcome()} says. Called by {@see ConfigProfileStore::publish()} in its transaction.
     * An approval by publishing is a real approval row decided by the publisher at that moment, audited as approved by publishing.
     *
     * @param list<ConfigEditor> $editors everybody who wrote the content since the last approved revision (the draft's editors and those of earlier unapproved revisions)
     * @param bool $reviewed the publisher sent the hash of the body they reviewed
     * @internal
     */
    public function open(ConfigActor $author, ConfigRevision $rev, array $editors = [], bool $reviewed = false): string
    {
        [$status, $forced] = $this->outcome($author, $rev->layer, $rev->clientId, $editors, $reviewed);
        $now = $this->sql->utcNow();
        if ($status === self::APPROVED) {
            $this->sql->run(
                'INSERT INTO security_config_approval (client_id, revision_id, status, requested_by, requested_role, decided_by, decided_role, reason, created_at, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$rev->clientId, $rev->id, $status, $author->userId, $author->role, $author->userId, $author->role, 'Approved by publishing.', $now, $now]
            );
            $this->audit->record(ConfigAudit::APPROVAL_APPROVED, $author->userId, 'security_config_revision', $rev->id, 'Revision approved by publishing.', ['client_id' => $rev->clientId, 'revision' => $rev->id, 'role' => $author->role, 'author' => $author->userId, 'by_publishing' => true, 'editors' => count($editors)]);

            return $status;
        }
        $this->sql->run(
            'INSERT INTO security_config_approval (client_id, revision_id, status, requested_by, requested_role, created_at) VALUES (?, ?, ?, ?, ?, ?)',
            [$rev->clientId, $rev->id, $status, $author->userId, $author->role, $now]
        );
        if ($status === self::PENDING) {
            $this->audit->record(ConfigAudit::APPROVAL_REQUESTED, $author->userId, 'security_config_revision', $rev->id, 'Approval requested.', ['client_id' => $rev->clientId, 'revision' => $rev->id, 'role' => $author->role, 'editors' => count($editors), 'forced' => $forced]);
        }

        return $status;
    }

    /**
     * Everybody whose work is in a revision that has not been approved yet: the editors of the revision itself and of every earlier revision of the profile back
     * to (not including) the last one that was approved or needed no approval, with the people who published a revision that has no editor records (a publisher who did not edit is not a writer). A revision that was only rejected, or is still
     * waiting, passes its writers on to the next one, so a whitespace change and a second publish do not clear anybody.
     *
     * A revision published before the editor record existed has no rows: the creator and updater recorded on its profile stand in for its editors (role
     * `unknown`), a profile that is gone gives nobody. `$upToNumber` limits the walk to revisions up to that number; `$currentRevisionId` is a revision that is
     * included even if it is already decided.
     *
     * @return list<array{user_id:int,role:string}>
     * @internal
     */
    public function writersBack(int $clientId, int $profileId, int $upToNumber, ?int $currentRevisionId = null): array
    {
        $out = [];
        $profile = null;
        $revs = $this->sql->all(
            'SELECT r.id, a.status, a.requested_by, a.requested_role FROM security_config_revision r LEFT JOIN security_config_approval a ON a.client_id = r.client_id AND a.revision_id = r.id WHERE r.client_id = ? AND r.profile_id = ? AND r.number <= ? ORDER BY r.number DESC',
            [$clientId, $profileId, $upToNumber]
        );
        foreach ($revs as $r) {
            $id = (int) $r['id'];
            if ($id !== $currentRevisionId && in_array($r['status'], [self::APPROVED, self::NOT_REQUIRED], true)) {
                break;
            }
            $rows = $this->sql->all('SELECT user_id, role FROM security_config_editor WHERE client_id = ? AND revision_id = ?', [$clientId, $id]);
            $recorded = $rows !== [];
            if (!$recorded) {
                $profile ??= $this->sql->one('SELECT created_by, updated_by FROM security_config_profile WHERE client_id = ? AND id = ?', [$clientId, $profileId]) ?? [];
                foreach (['created_by', 'updated_by'] as $k) {
                    if (isset($profile[$k])) {
                        $rows[] = ['user_id' => $profile[$k], 'role' => 'unknown'];
                    }
                }
            }
            foreach ($rows as $w) {
                $out[] = ['user_id' => (int) $w['user_id'], 'role' => (string) $w['role']];
            }
            if (!$recorded && $r['requested_by'] !== null) {   // only a revision without editor records: there the publisher is the best we know
                $out[] = ['user_id' => (int) $r['requested_by'], 'role' => (string) $r['requested_role']];
            }
        }

        return $out;
    }

    /** @return array{status:string,requested_by:int,requested_role:string,decided_by:?int,decided_role:?string,reason:string}|null */
    public function record(int $clientId, int $revisionId): ?array
    {
        $clientId = $this->ownerOf($clientId, $revisionId);
        $r = $this->sql->one('SELECT status, requested_by, requested_role, decided_by, decided_role, reason FROM security_config_approval WHERE client_id = ? AND revision_id = ?', [$clientId, $revisionId]);

        return $r === null ? null : ['status' => (string) $r['status'], 'requested_by' => (int) $r['requested_by'], 'requested_role' => (string) $r['requested_role'],
            'decided_by' => $r['decided_by'] === null ? null : (int) $r['decided_by'], 'decided_role' => $r['decided_role'] === null ? null : (string) $r['decided_role'], 'reason' => (string) $r['reason']];
    }

    /**
     * True when the revision may be deployed: approved, or approval was not required of its author, and its profile still exists. A revision without a record,
     * or whose profile was deleted, is not deployable.
     */
    public function isDeployable(int $clientId, int $revisionId): bool
    {
        $r = $this->record($clientId, $revisionId);

        return $r !== null && in_array($r['status'], [self::APPROVED, self::NOT_REQUIRED], true) && $this->profileExists($clientId, $revisionId);
    }

    /**
     * Who owns a revision as far as a department asking about it is concerned: the department itself, or client 0 when the revision is a company-wide one and the
     * host has a company scope (a department's deployment of a company-wide revision, already made, is checked against the company's approval; it also keeps
     * working, and can be ended, while the switch is off). This is for the module's own services: every path that answers a person looks the revision up in the
     * person's own department first.
     */
    public function ownerOf(int $clientId, int $revisionId): int
    {
        if ($clientId > 0 && $this->company !== null && $this->sql->one('SELECT id FROM security_config_revision WHERE client_id = 0 AND id = ?', [$revisionId]) !== null) {
            return 0;
        }

        return $clientId;
    }

    /** Whether the profile of a revision still exists (a deleted profile leaves its revisions behind). */
    public function profileExists(int $clientId, int $revisionId): bool
    {
        $clientId = $this->ownerOf($clientId, $revisionId);

        return $this->sql->one('SELECT r.id FROM security_config_revision r JOIN security_config_profile p ON p.client_id = r.client_id AND p.id = r.profile_id WHERE r.client_id = ? AND r.id = ?', [$clientId, $revisionId]) !== null;
    }

    /**
     * Closes the approvals still waiting on the revisions of a profile that was just deleted: rejected, with the reason, by the person who deleted it, audited.
     *
     * @internal
     */
    public function closeForDeletedProfile(ConfigActor $actor, int $clientId, int $profileId): int
    {
        $rows = $this->sql->all("SELECT a.revision_id FROM security_config_approval a JOIN security_config_revision r ON r.client_id = a.client_id AND r.id = a.revision_id WHERE a.client_id = ? AND r.profile_id = ? AND a.status = 'pending'", [$clientId, $profileId]);
        $n = 0;
        foreach ($rows as $r) {
            $rev = (int) $r['revision_id'];
            $closed = $this->sql->run("UPDATE security_config_approval SET status = 'rejected', decided_by = ?, decided_role = ?, reason = ?, decided_at = ? WHERE client_id = ? AND revision_id = ? AND status = 'pending'",
                [$actor->userId, $actor->role, 'The profile was deleted.', $this->sql->utcNow(), $clientId, $rev]);
            if ($closed === 1) {
                ++$n;
                $this->audit->record(ConfigAudit::APPROVAL_REJECTED, $actor->userId, 'security_config_revision', $rev, 'Revision rejected: its profile was deleted.', ['client_id' => $clientId, 'revision' => $rev, 'role' => $actor->role, 'profile_deleted' => true]);
            }
        }

        return $n;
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
        $rev = $this->sql->one('SELECT layer, profile_id, number FROM security_config_revision WHERE client_id = ? AND id = ?', [$clientId, $revisionId]);
        $rec = $this->record($clientId, $revisionId);
        if ($rev === null || $rec === null) {
            throw new \InvalidArgumentException('No such revision for this client.');
        }
        if (!$this->profileExists($clientId, $revisionId)) {
            throw new \LogicException('The profile of this revision was deleted; the revision can no longer be approved or rejected.');
        }
        if ($rec['status'] !== self::PENDING) {
            throw new \LogicException('This revision is not waiting for a decision (' . $rec['status'] . ').');
        }
        if (in_array($actor->userId, array_column($this->writersBack($clientId, (int) $rev['profile_id'], (int) $rev['number'], $revisionId), 'user_id'), true)) {
            throw new \LogicException('Nobody approves or rejects a revision they wrote, or one that carries content they wrote since the last approved revision.');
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
