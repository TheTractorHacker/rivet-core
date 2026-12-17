<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\ProviderRegistry;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityAccess;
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

    private readonly SecurityAccess $access;
    private readonly ConfigGate $gate;

    public function __construct(
        private readonly Sql $sql,
        private readonly ProviderRegistry $providers,
        private readonly ConfigApprovalService $approvals,
        ?ConfigGate $gate = null,
        private readonly SecurityAudit $audit = new SecurityAudit(),
        ?AccessPolicyInterface $policy = null,
    ) {
        $this->gate = $gate ?? ConfigGate::closed();
        $this->access = new SecurityAccess($policy);
    }

    public function create(ConfigActor $actor, int $clientId, string $provider, string $name, ConfigFormat $format, string $layer, string $layerRef, string $body, int $schemaVersion = 1): ConfigProfile
    {
        $this->gate->require();
        $this->access->require($actor->userId, SecurityAbility::CONFIG_EDIT, $clientId);
        if ($clientId <= 0 || $schemaVersion < 1 || !ConfigLayer::valid($layer)) {
            throw new \InvalidArgumentException('A profile needs a client, a schema version and a known layer.');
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
        $this->audit->record(ConfigAudit::PROFILE_CREATED, $actor->userId, 'security_config_profile', $id, 'Configuration profile created.', ['client_id' => $clientId, 'provider' => $provider, 'layer' => $layer, 'layer_ref' => $layerRef]);

        return $this->mustGet($clientId, $id);
    }

    /** Replaces the body of a draft or validated profile; it is a draft again and must be validated and published anew. Published revisions are untouched. */
    public function updateBody(ConfigActor $actor, int $clientId, int $id, string $body): ConfigProfile
    {
        $this->gate->require();
        $this->access->require($actor->userId, SecurityAbility::CONFIG_EDIT, $clientId);
        $this->checkSize($body);
        $n = $this->sql->run("UPDATE security_config_profile SET body = ?, status = 'draft', updated_by = ?, updated_at = ? WHERE client_id = ? AND id = ?", [$body, $actor->userId, $this->sql->utcNow(), $clientId, $id]);
        if ($n < 1) {
            throw new \InvalidArgumentException('No such profile for this client.');
        }
        $this->audit->record(ConfigAudit::PROFILE_UPDATED, $actor->userId, 'security_config_profile', $id, 'Configuration profile edited.', ['client_id' => $clientId]);

        return $this->mustGet($clientId, $id);
    }

    /** Deletes the profile; its revisions stay (deployments and the audit trail refer to them). */
    public function delete(ConfigActor $actor, int $clientId, int $id): bool
    {
        $this->gate->require();
        $this->access->require($actor->userId, SecurityAbility::CONFIG_EDIT, $clientId);
        $n = $this->sql->run('DELETE FROM security_config_profile WHERE client_id = ? AND id = ?', [$clientId, $id]);
        if ($n > 0) {
            $this->audit->record(ConfigAudit::PROFILE_DELETED, $actor->userId, 'security_config_profile', $id, 'Configuration profile deleted.', ['client_id' => $clientId]);
        }

        return $n > 0;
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
     */
    public function publish(ConfigActor $actor, int $clientId, int $id): ConfigRevision
    {
        $this->gate->require();
        $this->access->require($actor->userId, SecurityAbility::CONFIG_EDIT, $clientId);

        return $this->sql->transaction(function () use ($actor, $clientId, $id): ConfigRevision {
            $p = $this->mustGet($clientId, $id);
            $problems = ConfigValidator::validate($this->provider($p->provider), $p->format, $p->body);
            if ($problems !== []) {
                throw new \InvalidArgumentException('The profile does not validate: ' . implode(' ', $problems));
            }
            $hash = ConfigRevision::hashOf($p->provider, $p->schemaVersion, $p->format, $p->body);
            $last = $this->sql->one('SELECT * FROM security_config_revision WHERE client_id = ? AND profile_id = ? ORDER BY number DESC LIMIT 1', [$clientId, $id]);
            if ($last !== null && hash_equals((string) $last['content_hash'], $hash)) {
                return self::hydrateRevision($last)->asUnchanged();   // nothing new: the caller can see it through ->unchanged
            }
            $number = $last === null ? 1 : (int) $last['number'] + 1;
            $revId = $this->sql->insert(
                'INSERT INTO security_config_revision (client_id, profile_id, number, provider, schema_version, format, layer, layer_ref, body, content_hash, created_by, created_by_role, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$clientId, $id, $number, $p->provider, $p->schemaVersion, $p->format->value, $p->layer, $p->layerRef, $p->body, $hash, $actor->userId, $actor->role, $this->sql->utcNow()]
            );
            $this->sql->run("UPDATE security_config_profile SET status = 'validated' WHERE client_id = ? AND id = ?", [$clientId, $id]);
            $rev = $this->revision($clientId, $revId) ?? throw new \RuntimeException('The revision was not stored.');
            $this->audit->record(ConfigAudit::REVISION_PUBLISHED, $actor->userId, 'security_config_revision', $revId, 'Configuration revision published.', ['client_id' => $clientId, 'profile' => $id, 'number' => $number, 'hash' => $hash, 'role' => $actor->role]);
            $this->approvals->open($actor, $rev);

            return $rev;
        });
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
        }
        $total = (int) $this->sql->val('SELECT COUNT(*) ' . $from, $p);
        $rows = $this->sql->all('SELECT r.id, r.profile_id, p.name AS profile_name, r.provider, r.number, r.content_hash, r.created_by, r.created_by_role, r.created_at, '
            . 'a.status AS approval_status, a.requested_by, a.requested_role, a.decided_by, a.decided_role, a.reason, a.decided_at '
            . $from . ' ORDER BY r.created_at DESC, r.id DESC LIMIT ' . max(1, min(self::MAX_LIST, $limit)) . ' OFFSET ' . max(0, $offset), $p);

        return ['total' => $total, 'rows' => $rows];
    }

    /** One revision, no ability check: for the module's own services (deployment, drift), which check theirs. */
    public function revision(int $clientId, int $revisionId): ?ConfigRevision
    {
        $r = $this->sql->one('SELECT * FROM security_config_revision WHERE client_id = ? AND id = ?', [$clientId, $revisionId]);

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
