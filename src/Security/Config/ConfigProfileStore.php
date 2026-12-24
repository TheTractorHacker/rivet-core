<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

use RivetCore\Database\TransactionGuard;
use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\ProviderRegistry;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityAudit;

/**
 * Profiles (editable drafts) and revisions (immutable, hashed). Lifecycle: create or edit a draft, {@see validate()} it with the provider, {@see publish()} it
 * into a revision whose approval record is opened by {@see ConfigApprovalService}. Writes need `config.edit`, reads `security.view`, everything is filtered by
 * `client_id`, every change is audited, and the whole class refuses while the `config_management` switch is off.
 *
 * @api
 */
final class ConfigProfileStore
{
    public const MAX_LIST = 500;

    private readonly ConfigAccess $access;
    private readonly ConfigGate $gate;

    public function __construct(
        private readonly Sql $sql,
        private readonly ProviderRegistry $providers,
        private readonly ConfigApprovalService $approvals,
        ?ConfigGate $gate = null,
        private readonly SecurityAudit $audit = new SecurityAudit(),
        ?AccessPolicyInterface $policy = null,
        private readonly ?ConfigCompanyScope $company = null,
    ) {
        $this->gate = $gate ?? ConfigGate::closed();
        $this->access = new ConfigAccess($policy, $company);
    }

    public function create(ConfigActor $actor, int $clientId, string $provider, string $name, ConfigFormat $format, string $layer, string $layerRef, string $body, int $schemaVersion = 1): ConfigProfile
    {
        $this->gate->require();
        $this->access->require($actor->userId, SecurityAbility::CONFIG_EDIT, $clientId);
        if ($clientId < 0 || $schemaVersion < 1 || !ConfigLayer::valid($layer)) {
            throw new \InvalidArgumentException('A profile needs a client, a schema version and a known layer.');
        }
        if (($clientId === 0) !== ($layer === ConfigLayer::COMPANY)) {
            throw new \InvalidArgumentException('A company-wide profile (client 0) has the company layer, and only that.');
        }
        ConfigLayer::checkRef($layer, $layerRef);
        $this->provider($provider);
        $name = ConfigValidator::cleanName($name);
        $this->checkSize($body);
        $now = $this->sql->utcNow();
        $id = $this->sql->insert(
            "INSERT INTO security_config_profile (client_id, provider, name, schema_version, format, layer, layer_ref, body, status, created_by, updated_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'draft', ?, ?, ?, ?)",
            [$clientId, $provider, $name, $schemaVersion, $format->value, $layer, $layerRef, $body, $actor->userId, $actor->userId, $now, $now]
        );
        $this->noteEditor($clientId, $id, $actor, $now);
        $this->audit->record(ConfigAudit::PROFILE_CREATED, $actor->userId, 'security_config_profile', $id, 'Configuration profile created.', ['client_id' => $clientId, 'provider' => $provider, 'layer' => $layer, 'layer_ref' => $layerRef]);

        return $this->mustGet($clientId, $id);
    }

    /**
     * Replaces the body of a draft or validated profile; it is a draft again and must be validated and published anew. Published revisions are untouched. The
     * editor is recorded: whoever wrote the draft since the last revision is known when it is published and approved.
     */
    public function updateBody(ConfigActor $actor, int $clientId, int $id, string $body): ConfigProfile
    {
        $this->gate->require();
        $this->access->require($actor->userId, SecurityAbility::CONFIG_EDIT, $clientId);
        $this->checkSize($body);
        TransactionGuard::run($this->sql->database(), function () use ($actor, $clientId, $id, $body): void {
            $row = $this->sql->one('SELECT * FROM security_config_profile WHERE client_id = ? AND id = ? FOR UPDATE', [$clientId, $id]);
            if ($row === null) {
                throw new \InvalidArgumentException('No such profile for this client.');
            }
            $now = $this->sql->utcNow();
            $this->seedLegacyEditors($clientId, $row, $actor);   // before the body changes: it needs the old one
            $this->seedLegacyRevisionEditors($clientId, $row);   // and before updated_by is overwritten
            $this->sql->run("UPDATE security_config_profile SET body = ?, status = 'draft', updated_by = ?, updated_at = ? WHERE client_id = ? AND id = ?", [$body, $actor->userId, $now, $clientId, $id]);
            $this->noteEditor($clientId, $id, $actor, $now);
        }, $this->audit->service());
        $this->audit->record(ConfigAudit::PROFILE_UPDATED, $actor->userId, 'security_config_profile', $id, 'Configuration profile edited.', ['client_id' => $clientId]);

        return $this->mustGet($clientId, $id);
    }

    /**
     * Deletes the profile; its revisions stay (deployments and the audit trail refer to them), but they can no longer be approved or deployed: an approval
     * still waiting is closed as rejected, audited, so nothing offers it any more.
     */
    public function delete(ConfigActor $actor, int $clientId, int $id): bool
    {
        $this->gate->require();
        $this->access->require($actor->userId, SecurityAbility::CONFIG_EDIT, $clientId);

        return TransactionGuard::run($this->sql->database(), function () use ($actor, $clientId, $id): bool {
            $n = $this->sql->run('DELETE FROM security_config_profile WHERE client_id = ? AND id = ?', [$clientId, $id]);
            if ($n > 0) {
                $this->sql->run('DELETE FROM security_config_editor WHERE client_id = ? AND profile_id = ? AND revision_id = 0', [$clientId, $id]);
                $this->approvals->closeForDeletedProfile($actor, $clientId, $id);
                $this->audit->record(ConfigAudit::PROFILE_DELETED, $actor->userId, 'security_config_profile', $id, 'Configuration profile deleted.', ['client_id' => $clientId]);
            }

            return $n > 0;
        }, $this->audit->service());
    }

    /**
     * Validates the stored body with the provider. A clean result marks the profile `validated`.
     *
     * @return list<string> the problems
     */
    public function validate(ConfigActor $actor, int $clientId, int $id): array
    {
        $this->gate->require();
        $this->access->require($actor->userId, SecurityAbility::CONFIG_EDIT, $clientId);
        $p = $this->mustGet($clientId, $id);
        $problems = ConfigValidator::validate($this->provider($p->provider), $p->format, $p->body);
        if ($problems === [] && $p->status !== 'validated') {
            $this->sql->run("UPDATE security_config_profile SET status = 'validated' WHERE client_id = ? AND id = ? AND body = ?", [$clientId, $id, $p->body]);
        }

        return $problems;
    }

    /**
     * Publishes a validated profile as the next immutable revision and opens its approval record. The body is validated again here (the draft may have changed
     * after the last validation); an identical body to the newest revision publishes nothing new and returns that revision.
     *
     * `$expectedHash` is the {@see ConfigProfile::contentHash()} of the body the publisher reviewed. When it names another body (the draft was edited after the
     * review) nothing is published and a {@see ConfigConflict} is thrown. Everybody who wrote the draft since the last revision is recorded with the revision, and
     * approval is required when the publisher or ANY of them needs it under the policy (see {@see ConfigApprovalService::open()}); none of them may approve it.
     *
     * A caller that sends no hash cannot say what was reviewed, so it is trusted only for a draft nobody else wrote: when another person (or somebody Core cannot
     * identify, as on a draft from before the editor record existed) wrote it, the revision waits for approval whatever the policy says about the publisher.
     *
     * @throws ConfigConflict
     */
    public function publish(ConfigActor $actor, int $clientId, int $id, ?string $expectedHash = null): ConfigRevision
    {
        $this->gate->require();
        $this->access->require($actor->userId, SecurityAbility::CONFIG_EDIT, $clientId);
        if ($expectedHash !== null && preg_match('/^[0-9a-f]{64}$/D', $expectedHash) !== 1) {
            throw new \InvalidArgumentException('The reviewed hash is 64 lower-case hex characters.');
        }

        return TransactionGuard::run($this->sql->database(), function () use ($actor, $clientId, $id, $expectedHash): ConfigRevision {
            $row = $this->sql->one('SELECT * FROM security_config_profile WHERE client_id = ? AND id = ? FOR UPDATE', [$clientId, $id]) ?? throw new \InvalidArgumentException('No such profile for this client.');
            $p = self::hydrateProfile($row);
            if ($expectedHash !== null && !hash_equals($p->contentHash(), $expectedHash)) {
                throw new ConfigConflict('The draft changed after it was reviewed; review the current body and publish again.');
            }
            $problems = ConfigValidator::validate($this->provider($p->provider), $p->format, $p->body);
            if ($problems !== []) {
                throw new \InvalidArgumentException('The profile does not validate: ' . implode(' ', $problems));
            }
            $hash = ConfigRevision::hashOf($p->provider, $p->schemaVersion, $p->format, $p->body);
            $last = $this->sql->one('SELECT * FROM security_config_revision WHERE client_id = ? AND profile_id = ? ORDER BY number DESC LIMIT 1', [$clientId, $id]);
            if ($last !== null && hash_equals((string) $last['content_hash'], $hash)) {
                $same = self::hydrateRevision($last);
                // nothing new: the caller can see it through ->unchanged. When the revision is still waiting and the publisher qualifies, this publish approves it.
                $this->approvals->approvePendingByPublishing($actor, $same, $this->editorsOf($clientId, $row, $actor), $expectedHash !== null);

                return $same->asUnchanged();
            }
            $this->seedLegacyEditors($clientId, $row, $actor);
            $editors = $this->editorsOf($clientId, $row, $actor);
            $number = $last === null ? 1 : (int) $last['number'] + 1;
            $revId = $this->sql->insert(
                'INSERT INTO security_config_revision (client_id, profile_id, number, provider, schema_version, format, layer, layer_ref, body, content_hash, created_by, created_by_role, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$clientId, $id, $number, $p->provider, $p->schemaVersion, $p->format->value, $p->layer, $p->layerRef, $p->body, $hash, $actor->userId, $actor->role, $this->sql->utcNow()]
            );
            $this->sql->run('UPDATE security_config_editor SET revision_id = ? WHERE client_id = ? AND profile_id = ? AND revision_id = 0', [$revId, $clientId, $id]);
            $this->sql->run("UPDATE security_config_profile SET status = 'validated' WHERE client_id = ? AND id = ?", [$clientId, $id]);
            $rev = $this->revision($clientId, $revId) ?? throw new \RuntimeException('The revision was not stored.');
            $this->audit->record(ConfigAudit::REVISION_PUBLISHED, $actor->userId, 'security_config_revision', $revId, 'Configuration revision published.', ['client_id' => $clientId, 'profile' => $id, 'number' => $number, 'hash' => $hash, 'role' => $actor->role, 'editors' => count($editors), 'reviewed_hash' => $expectedHash !== null]);
            $this->approvals->open($actor, $rev, $editors, $expectedHash !== null);

            return $rev;
        }, $this->audit->service());
    }

    /** Records `$actor` as an editor of the open draft of a profile (their latest role stands). */
    private function noteEditor(int $clientId, int $profileId, ConfigActor $actor, string $now): void
    {
        $this->sql->run(
            'INSERT INTO security_config_editor (client_id, profile_id, revision_id, user_id, role, edited_at) VALUES (?, ?, 0, ?, ?, ?) ON DUPLICATE KEY UPDATE role = VALUES(role), edited_at = VALUES(edited_at)',
            [$clientId, $profileId, $actor->userId, $actor->role, $now]
        );
    }

    /**
     * A revision published before the editor record existed, and not approved yet, has no rows: its writers are only known through the creator and updater
     * recorded on the profile, which the next save overwrites. They are written down here first (role `unknown`; user 0 when the updater was not recorded), so
     * nobody who wrote that content can approve it later.
     *
     * @param array<string,mixed> $row the profile row, read FOR UPDATE
     */
    private function seedLegacyRevisionEditors(int $clientId, array $row): void
    {
        $id = (int) $row['id'];
        $revs = $this->sql->all(
            "SELECT r.id, r.created_by FROM security_config_revision r LEFT JOIN security_config_approval a ON a.client_id = r.client_id AND a.revision_id = r.id WHERE r.client_id = ? AND r.profile_id = ? AND (a.status IS NULL OR a.status NOT IN ('approved', 'not_required')) AND NOT EXISTS (SELECT 1 FROM security_config_editor e WHERE e.client_id = r.client_id AND e.revision_id = r.id)",
            [$clientId, $id]
        );
        foreach ($revs as $r) {
            $who = [$row['created_by'] === null ? 0 : (int) $row['created_by'], $row['updated_by'] === null ? 0 : (int) $row['updated_by'], (int) $r['created_by']];
            foreach (array_unique($who) as $u) {
                $this->sql->run(
                    "INSERT INTO security_config_editor (client_id, profile_id, revision_id, user_id, role, edited_at) VALUES (?, ?, ?, ?, 'unknown', ?) ON DUPLICATE KEY UPDATE edited_at = edited_at",
                    [$clientId, $id, (int) $r['id'], $u, (string) $row['updated_at']]
                );
            }
        }
    }

    /**
     * A profile from before the editor record existed has no rows at all. When its draft differs from the newest revision (or there is none) somebody wrote it:
     * the recorded updater, and the recorded creator while nothing was published yet, are entered as the editors of the draft. Their role was not recorded: it is
     * `unknown` unless they are the current actor, and a writer that is not recorded either is user 0 `unknown`. Nothing is entered for a draft that equals
     * its newest revision (nobody wrote anything since), nor for a profile that already has rows.
     *
     * @param array<string,mixed> $row the profile row, read FOR UPDATE
     */
    private function seedLegacyEditors(int $clientId, array $row, ConfigActor $current): void
    {
        foreach ($this->legacyDraftWriters($clientId, $row, $current) as [$u, $role]) {
            $this->sql->run(
                'INSERT INTO security_config_editor (client_id, profile_id, revision_id, user_id, role, edited_at) VALUES (?, ?, 0, ?, ?, ?) ON DUPLICATE KEY UPDATE edited_at = edited_at',
                [$clientId, (int) $row['id'], $u, $role, (string) $row['updated_at']]
            );
        }
    }

    /**
     * The writers of a draft that has no editor rows, see {@see seedLegacyEditors()}; empty for a profile that already has rows or a draft nobody changed.
     *
     * @param array<string,mixed> $row
     * @return list<array{0:int,1:string}> user id and role
     */
    private function legacyDraftWriters(int $clientId, array $row, ConfigActor $current): array
    {
        $id = (int) $row['id'];
        if ((int) $this->sql->val('SELECT COUNT(*) FROM security_config_editor WHERE client_id = ? AND profile_id = ?', [$clientId, $id]) > 0) {
            return [];
        }
        $last = $this->sql->one('SELECT body FROM security_config_revision WHERE client_id = ? AND profile_id = ? ORDER BY number DESC LIMIT 1', [$clientId, $id]);
        if ($last !== null && (string) $last['body'] === (string) $row['body']) {
            return [];
        }
        $who = [$row['updated_by'] === null ? 0 : (int) $row['updated_by']];
        if ($last === null) {
            $who[] = $row['created_by'] === null ? 0 : (int) $row['created_by'];
        }

        return array_map(static fn (int $u): array => [$u, $u === $current->userId ? $current->role : 'unknown'], array_values(array_unique($who)));
    }

    /**
     * Everybody whose work the next revision of a profile would carry: the editors of the draft and those of earlier revisions that were never approved.
     *
     * @param array<string,mixed> $row the profile row
     * @return list<ConfigEditor>
     */
    private function editorsOf(int $clientId, array $row, ConfigActor $actor): array
    {
        $id = (int) $row['id'];
        $rows = array_map(static fn (array $e): array => [(int) $e['user_id'], (string) $e['role']],
            $this->sql->all('SELECT user_id, role FROM security_config_editor WHERE client_id = ? AND profile_id = ? AND revision_id = 0 ORDER BY user_id', [$clientId, $id]));
        $rows = $rows !== [] ? $rows : $this->legacyDraftWriters($clientId, $row, $actor);
        foreach ($this->approvals->writersBack($clientId, $id, PHP_INT_MAX) as $w) {
            $rows[] = [$w['user_id'], $w['role']];
        }

        return array_map(static fn (array $e): ConfigEditor => new ConfigEditor($e[0], $e[1]), $rows);
    }

    /**
     * What publishing the draft would do for `$actor` right now, without publishing: `not_required`, `pending` or `approved` (the publish itself counts as the
     * approval). `$withHash` says whether the publish will carry the hash of the body they are looking at (an edition that shows the changes and sends the hash
     * says true). An edition labels its button "Approve and publish" when this is `approved`, and shows the changes first. Needs `config.edit`.
     */
    public function publishOutcome(ConfigActor $actor, int $clientId, int $id, bool $withHash = true): string
    {
        $this->gate->require();
        $this->access->require($actor->userId, SecurityAbility::CONFIG_EDIT, $clientId);
        $row = $this->sql->one('SELECT * FROM security_config_profile WHERE client_id = ? AND id = ?', [$clientId, $id]) ?? throw new \InvalidArgumentException('No such profile for this client.');

        $p = self::hydrateProfile($row);
        $last = $this->sql->one('SELECT * FROM security_config_revision WHERE client_id = ? AND profile_id = ? ORDER BY number DESC LIMIT 1', [$clientId, $id]);
        $outcome = $this->approvals->outcome($actor, (string) $row['layer'], $clientId, $this->editorsOf($clientId, $row, $actor), $withHash)[0];
        if ($last === null || !hash_equals((string) $last['content_hash'], ConfigRevision::hashOf($p->provider, $p->schemaVersion, $p->format, $p->body))) {
            return $outcome;
        }
        // The body is the newest revision's: publishing creates nothing. It approves that revision only while it is waiting and the publisher qualifies.
        $rec = $this->approvals->record($clientId, (int) $last['id']);
        if ($rec !== null && $rec['status'] === ConfigApprovalService::PENDING) {
            return $outcome === ConfigApprovalService::APPROVED ? ConfigApprovalService::APPROVED : ConfigApprovalService::PENDING;
        }

        return $rec !== null && $rec['status'] === ConfigApprovalService::REJECTED ? ConfigApprovalService::PENDING : ConfigApprovalService::NOT_REQUIRED;
    }

    public function get(?int $actorUserId, int $clientId, int $id): ?ConfigProfile
    {
        $this->gate->require();
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);

        return $this->find($clientId, $id);
    }

    /** @return list<ConfigProfile> */
    public function list(?int $actorUserId, int $clientId, ?string $provider = null, int $limit = 100): array
    {
        $this->gate->require();
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $sql = 'SELECT * FROM security_config_profile WHERE client_id = ?';
        $p = [$clientId];
        if ($provider !== null) {
            $sql .= ' AND provider = ?';
            $p[] = $provider;
        }
        $sql .= ' ORDER BY id DESC LIMIT ' . max(1, min(self::MAX_LIST, $limit));

        return array_map(self::hydrateProfile(...), $this->sql->all($sql, $p));
    }

    /** @return list<ConfigRevision> newest first */
    public function revisions(?int $actorUserId, int $clientId, int $profileId, int $limit = 50): array
    {
        $this->gate->require();
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);

        return array_map(self::hydrateRevision(...), $this->sql->all(
            'SELECT * FROM security_config_revision WHERE client_id = ? AND profile_id = ? ORDER BY number DESC LIMIT ' . max(1, min(self::MAX_LIST, $limit)),
            [$clientId, $profileId]
        ));
    }

    /**
     * The approvals queue: the revisions of every profile of the client, newest first, with the profile's name and the approval record, no body. `$approval` is
     * pending, approved, rejected or not_required; null lists all (including revisions without a record). A deleted profile leaves its revisions, name null.
     *
     * @return array{total:int,rows:list<array<string,mixed>>}
     */
    public function approvalQueue(?int $actorUserId, int $clientId, ?string $approval, int $limit, int $offset): array
    {
        $this->gate->require();
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $from = 'FROM security_config_revision r LEFT JOIN security_config_approval a ON a.client_id = r.client_id AND a.revision_id = r.id'
            . ' LEFT JOIN security_config_profile p ON p.client_id = r.client_id AND p.id = r.profile_id WHERE r.client_id = ?';
        $p = [$clientId];
        if ($approval !== null) {
            $from .= ' AND a.status = ?';
            $p[] = $approval;
            if ($approval === ConfigApprovalService::PENDING) {
                $from .= ' AND p.id IS NOT NULL';   // nobody can decide on a revision whose profile was deleted (see ConfigApprovalService::decide())
            }
        }
        $total = (int) $this->sql->val('SELECT COUNT(*) ' . $from, $p);
        $rows = $this->sql->all('SELECT r.id, r.profile_id, p.name AS profile_name, r.provider, r.number, r.content_hash, r.created_by, r.created_by_role, r.created_at, '
            . 'a.status AS approval_status, a.requested_by, a.requested_role, a.decided_by, a.decided_role, a.reason, a.decided_at '
            . $from . ' ORDER BY r.created_at DESC, r.id DESC LIMIT ' . max(1, min(self::MAX_LIST, $limit)) . ' OFFSET ' . max(0, $offset), $p);

        return ['total' => $total, 'rows' => $rows];
    }

    /** Whether the person holds `$ability` on the company as a whole (the host switch is on and the policy says yes to the subject `('company', 0)`); throws AccessDenied otherwise. */
    public function requireCompanyRight(?int $actorUserId, string $ability, bool $evenWhenOff = false): void
    {
        $this->gate->require();
        $this->access->requireCompany($actorUserId, $ability, $evenWhenOff);
    }

    /**
     * What a department may know of company-wide profiles: that one applies to its devices. Name, provider, the newest deployable revision number and when it
     * was published, never the body, the hash or anything about another department. Needs `security.view` on the department. Empty while the switch is off.
     *
     * @return list<array{profile_id:int,name:string,provider:string,revision:int,published_at:string}>
     */
    public function companyApplies(?int $actorUserId, int $clientId): array
    {
        $this->gate->require();
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        if ($clientId <= 0 || $this->company === null || !$this->company->enabled()) {
            return [];
        }
        $out = [];
        foreach ($this->sql->all("SELECT p.id, p.name, p.provider FROM security_config_profile p WHERE p.client_id = 0 AND p.layer = 'company' ORDER BY p.provider, p.name LIMIT " . self::MAX_LIST) as $p) {
            $r = $this->sql->one(
                "SELECT r.number, r.created_at FROM security_config_revision r JOIN security_config_approval a ON a.client_id = r.client_id AND a.revision_id = r.id WHERE r.client_id = 0 AND r.profile_id = ? AND a.status IN ('approved', 'not_required') ORDER BY r.number DESC LIMIT 1",
                [(int) $p['id']]
            );
            if ($r !== null) {
                $out[] = ['profile_id' => (int) $p['id'], 'name' => (string) $p['name'], 'provider' => (string) $p['provider'], 'revision' => (int) $r['number'], 'published_at' => (string) $r['created_at']];
            }
        }

        return $out;
    }

    /**
     * One revision, no ability check: for the module's own services (deployment, drift), which check theirs. `$withCompany` also finds a company-wide revision
     * (a department's deployment of it, which keeps working and can be ended while the switch is off); a caller that answers a person must leave it off, so that
     * a department never reads the company's text, or learns that a revision id is a company one, through its own routes.
     */
    public function revision(int $clientId, int $revisionId, bool $withCompany = false): ?ConfigRevision
    {
        $r = $this->sql->one('SELECT * FROM security_config_revision WHERE client_id = ? AND id = ?', [$clientId, $revisionId]);
        if ($r === null && $withCompany && $clientId > 0 && $this->company !== null) {
            $r = $this->sql->one('SELECT * FROM security_config_revision WHERE client_id = 0 AND id = ?', [$revisionId]);
        }

        return $r === null ? null : self::hydrateRevision($r);
    }

    private function find(int $clientId, int $id): ?ConfigProfile
    {
        $r = $this->sql->one('SELECT * FROM security_config_profile WHERE client_id = ? AND id = ?', [$clientId, $id]);

        return $r === null ? null : self::hydrateProfile($r);
    }

    private function mustGet(int $clientId, int $id): ConfigProfile
    {
        return $this->find($clientId, $id) ?? throw new \InvalidArgumentException('No such profile for this client.');
    }

    private function provider(string $id): \RivetCore\Security\SecurityProvider
    {
        return $this->providers->get($id) ?? throw new \InvalidArgumentException('Unknown provider ' . $id . '.');
    }

    private function checkSize(string $body): void
    {
        if (strlen($body) > ConfigValidator::MAX_BYTES) {
            throw new \InvalidArgumentException('The body is larger than ' . ConfigValidator::MAX_BYTES . ' bytes.');
        }
    }

    /** @param array<string,mixed> $r */
    private static function hydrateProfile(array $r): ConfigProfile
    {
        return new ConfigProfile((int) $r['id'], (int) $r['client_id'], (string) $r['provider'], (string) $r['name'], (int) $r['schema_version'], ConfigFormat::from((string) $r['format']),
            (string) $r['layer'], (string) $r['layer_ref'], (string) $r['body'], (string) $r['status'], $r['updated_by'] === null ? null : (int) $r['updated_by'], (string) $r['updated_at']);
    }

    /** @param array<string,mixed> $r */
    private static function hydrateRevision(array $r): ConfigRevision
    {
        return new ConfigRevision((int) $r['id'], (int) $r['client_id'], (int) $r['profile_id'], (int) $r['number'], (string) $r['provider'], (int) $r['schema_version'], ConfigFormat::from((string) $r['format']),
            (string) $r['layer'], (string) $r['layer_ref'], (string) $r['body'], (string) $r['content_hash'], (int) $r['created_by'], (string) $r['created_by_role'], (string) $r['created_at']);
    }
}
