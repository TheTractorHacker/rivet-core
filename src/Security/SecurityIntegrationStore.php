<?php

declare(strict_types=1);

namespace RivetCore\Security;

use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Crypto\EnvelopeInterface;
use RivetCore\Rmm\Support\Sql;

/**
 * Per-client provider connection settings (table `security_integration`). Every statement filters on `client_id`. Secret fields (those the provider's schema marks
 * `secret`, or whatever the caller passes as secrets) are sealed together in one ADR-011 envelope bound to client and provider; they are never stored in clear, never
 * returned by {@see get()} or {@see list()} and never written to the audit log (only their names). A provider that needs a secret to call its tool gets it through
 * {@see withSecrets()} for the length of the call.
 *
 * With a policy, reads need `security.view` and writes `security.manage` on the client. Create, update and delete are audited.
 *
 * A company-wide (global) connection is a row with `client_id` 0 ({@see GLOBAL_CLIENT_ID}); the unique key (client_id, provider) already allows one per provider.
 * It serves every client that has no row of its own for the provider: {@see forClient()} returns the client's own row, else the global one, and
 * {@see withSecretsFor()} opens whichever applies. A client row, even a disabled one, always wins (that is how a client opts out or overrides). Writing the
 * global row asks the policy at the role level (`$clientId = 0`) for `security.manage` and, for Wazuh, `wazuh.manager.edit`; the HTTP layer additionally
 * requires the highest role. The sealed secrets of the global row are bound to client 0, so they cannot be opened as any client's.
 *
 * @api
 */
final class SecurityIntegrationStore
{
    /** The client id of the company-wide connection (no client has id 0). */
    public const GLOBAL_CLIENT_ID = 0;

    private readonly SecurityAccess $access;

    public function __construct(
        private readonly Sql $sql,
        private readonly EnvelopeInterface $envelope,
        private readonly SecurityAudit $audit = new SecurityAudit(),
        ?AccessPolicyInterface $policy = null,
        private readonly ?SecurityRoleResolver $roles = null,
    ) {
        $this->access = new SecurityAccess($policy);
    }

    /** Settings whose change points the connection at another server (or another trust anchor): the stored secrets must not follow. */
    public const ADDRESS_SETTINGS = ['manager_url', 'indexer_url', 'ca_pem', 'url', 'base_url', 'api_url'];

    /**
     * True when the address settings differ (host, port and path of a URL, or the CA certificate). Case and a trailing dot or slash of a URL are not a change.
     *
     * @param array<string,mixed> $old
     * @param array<string,mixed> $new
     */
    public static function addressChanged(array $old, array $new): bool
    {
        foreach (self::ADDRESS_SETTINGS as $k) {
            $a = isset($old[$k]) && is_string($old[$k]) ? trim($old[$k]) : '';
            $b = isset($new[$k]) && is_string($new[$k]) ? trim($new[$k]) : '';
            if ($k !== 'ca_pem') {
                $a = $a === '' ? '' : Wazuh\WazuhConnectionIdentity::normalise($a);
                $b = $b === '' ? '' : Wazuh\WazuhConnectionIdentity::normalise($b);
            }
            if ($a !== $b) {
                return true;
            }
        }

        return false;
    }

    /**
     * Provider connections are administrator-only: with a policy in force the actor must hold the `super_admin` role for the client (the edition's
     * {@see SecurityRoleResolver}, passed as the last constructor argument; without one every write is refused). The REST routes call this for the test route too.
     *
     * @throws SecurityIntegrationException
     */
    public function requireAdministrator(int|SecuritySystemActor|null $actor, int $clientId): void
    {
        $this->access->requireAdministrator($actor, $clientId, $this->roles);
    }

    /**
     * Creates or updates the connection. `$enabled` null keeps the stored state (a new integration starts enabled); `$secrets` null keeps the stored secrets; an array replaces them (a name with value null or '' is removed).
     *
     * @param array<string,mixed> $settings non-secret
     * @param array<string,string|null>|null $secrets
     * @param int|null $expectedVersion the {@see SecurityIntegration::$version} the caller read: address, settings and secrets are written in **one** statement that
     *                                  applies only to that version, else {@see SecurityIntegrationException::CONFLICT} and nothing is written (two administrators saving at once)
     */
    public function save(?int $actorUserId, int $clientId, string $provider, array $settings, ?array $secrets = null, ?bool $enabled = null, ?int $expectedVersion = null): SecurityIntegration
    {
        $this->assertKey($clientId, $provider);
        $this->requireWrite($actorUserId, $clientId, $provider);
        $now = $this->sql->utcNow();
        $row = $this->sql->one('SELECT id, enabled, secrets_enc, settings_json, row_version FROM security_integration WHERE client_id = ? AND provider = ?', [$clientId, $provider]);
        if ($row !== null && $expectedVersion !== null && (int) ($row['row_version'] ?? 0) !== $expectedVersion) {
            throw SecurityIntegrationException::conflict();
        }
        $oldSettings = $row === null ? [] : json_decode((string) ($row['settings_json'] ?? ''), true);
        // a changed address must never receive the secrets stored for the old one: they are dropped unless the caller sends them again
        $moved = $row !== null && self::addressChanged(is_array($oldSettings) ? $oldSettings : [], $settings);
        $settingsJson = (string) json_encode($settings === [] ? new \stdClass() : $settings, JSON_UNESCAPED_SLASHES);
        $secretNames = [];
        if ($secrets !== null) {
            $merged = array_filter($secrets, static fn ($v): bool => is_string($v) && $v !== '');
            $secretNames = array_keys($merged);
            $enc = $merged === [] ? null : $this->envelope->seal((string) json_encode($merged), self::context($clientId, $provider));
        } elseif ($moved) {
            $enc = null;
            $secretNames = [];
        } else {
            $enc = $row['secrets_enc'] ?? null;
            $secretNames = $this->namesOf(is_string($enc) ? $enc : null, $clientId, $provider);
        }
        if ($row === null) {
            $enabled ??= true;
            $id = $this->sql->insert(
                'INSERT INTO security_integration (client_id, provider, enabled, settings_json, secrets_enc, created_by, updated_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$clientId, $provider, $enabled ? 1 : 0, $settingsJson, $enc, $actorUserId, $actorUserId, $now, $now]
            );
            $this->audit->record(SecurityAudit::INTEGRATION_CREATED, $actorUserId, 'security_integration', $id, "Security integration $provider created", ['client_id' => $clientId, 'provider' => $provider, 'secret_names' => $secretNames]);
            $this->connectionChanged($provider, $clientId);
        } else {
            $id = (int) $row['id'];
            $was = (int) ($row['enabled'] ?? 1) === 1;
            $enabled ??= $was;
            $done = $this->sql->run(
                'UPDATE security_integration SET enabled = ?, settings_json = ?, secrets_enc = ?, updated_by = ?, updated_at = ?, row_version = row_version + 1 WHERE id = ? AND client_id = ? AND row_version = ?',
                [$enabled ? 1 : 0, $settingsJson, $enc, $actorUserId, $now, $id, $clientId, (int) ($row['row_version'] ?? 0)]
            );
            if ($done !== 1) {
                throw SecurityIntegrationException::conflict();   // saved by someone else between the read and the write: nothing of ours was written
            }
            $this->audit->record(SecurityAudit::INTEGRATION_UPDATED, $actorUserId, 'security_integration', $id, "Security integration $provider updated", ['client_id' => $clientId, 'provider' => $provider, 'secrets_replaced' => $secrets !== null, 'secret_names' => $secretNames, 'enabled' => $enabled] + ($was !== $enabled ? ['enabled_changed' => true, 'enabled_was' => $was] : []) + ($moved ? ['address_changed' => true, 'secrets_dropped' => $secrets === null] : []));
            if ($moved) {
                $this->connectionChanged($provider, $clientId);
            }
        }

        return new SecurityIntegration($id, $clientId, $provider, $enabled, $settings, $secretNames, $now, $row === null ? 0 : (int) ($row['row_version'] ?? 0) + 1);
    }

    /** The row of exactly this scope (a client's own, or the global one for client 0); never falls back, see {@see forClient()}. */
    public function get(?int $actorUserId, int $clientId, string $provider): ?SecurityIntegration
    {
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $row = $this->sql->one('SELECT * FROM security_integration WHERE client_id = ? AND provider = ?', [$clientId, $provider]);

        return $row === null ? null : $this->hydrate($row);
    }

    /**
     * The connection that applies to the client: its own row, else the company-wide one (null when neither exists). The result's `isGlobal()` says which.
     * Needs `security.view` on the client; the global row is readable by anyone who may view the client (it holds no secret).
     */
    public function forClient(?int $actorUserId, int $clientId, string $provider): ?SecurityIntegration
    {
        if ($clientId <= 0) {
            return null;
        }
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $row = $this->sql->one('SELECT * FROM security_integration WHERE client_id IN (?, ?) AND provider = ? ORDER BY client_id DESC LIMIT 1', [$clientId, self::GLOBAL_CLIENT_ID, $provider]);

        return $row === null ? null : $this->hydrate($row);
    }

    /**
     * Every connection that applies to the client: its own rows plus each global row of a provider the client has no row for.
     *
     * @return list<SecurityIntegration>
     */
    public function listEffective(?int $actorUserId, int $clientId): array
    {
        if ($clientId <= 0) {
            return [];
        }
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $out = [];
        foreach ($this->sql->all('SELECT * FROM security_integration WHERE client_id IN (?, ?) ORDER BY provider, client_id DESC', [$clientId, self::GLOBAL_CLIENT_ID]) as $row) {
            $key = (string) $row['provider'];
            if (!isset($out[$key])) {
                $out[$key] = $this->hydrate($row);   // the client's own row sorts first
            }
        }

        return array_values($out);
    }

    /**
     * The clients a global connection of this provider serves: every client with an active enrolled device that has no row of its own for the provider
     * (an own row, enabled or not, is an override). No policy check: it returns ids only and is for the scheduler.
     *
     * @return list<int>
     */
    public function servedClients(string $provider): array
    {
        $out = [];
        foreach ($this->sql->all(
            'SELECT DISTINCT d.client_id FROM endpoint_agent_devices d WHERE d.client_id > 0 AND d.revoked_at IS NULL AND d.retired_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM security_integration i WHERE i.client_id = d.client_id AND i.provider = ?) ORDER BY d.client_id LIMIT 5000',
            [$provider]
        ) as $r) {
            $out[] = (int) $r['client_id'];
        }

        return $out;
    }

    /** True when an enabled company-wide row exists for the provider. No policy check (a flag, for the scheduler and resolvers). */
    public function globalEnabled(string $provider): bool
    {
        return (int) ($this->sql->val('SELECT enabled FROM security_integration WHERE client_id = ? AND provider = ?', [self::GLOBAL_CLIENT_ID, $provider]) ?? 0) === 1;
    }

    /** True when this client has a row of its own for the provider (an override of the global one). No policy check. */
    public function hasOwn(int $clientId, string $provider): bool
    {
        return $clientId > 0 && $this->sql->one('SELECT id FROM security_integration WHERE client_id = ? AND provider = ?', [$clientId, $provider]) !== null;
    }

    /** @return list<SecurityIntegration> */
    public function list(?int $actorUserId, int $clientId): array
    {
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);

        return array_map($this->hydrate(...), $this->sql->all('SELECT * FROM security_integration WHERE client_id = ? ORDER BY provider', [$clientId]));
    }

    public function delete(?int $actorUserId, int $clientId, string $provider): bool
    {
        $this->requireWrite($actorUserId, $clientId, $provider);
        $row = $this->sql->one('SELECT id FROM security_integration WHERE client_id = ? AND provider = ?', [$clientId, $provider]);
        if ($row === null) {
            return false;
        }
        $this->sql->run('DELETE FROM security_integration WHERE id = ? AND client_id = ?', [(int) $row['id'], $clientId]);
        $this->audit->record(SecurityAudit::INTEGRATION_DELETED, $actorUserId, 'security_integration', (int) $row['id'], "Security integration $provider deleted", ['client_id' => $clientId, 'provider' => $provider]);
        $this->connectionChanged($provider, $clientId);

        return true;
    }

    /**
     * Runs `$use` with the decrypted secrets (an empty array when there are none or they cannot be opened) and returns its result. For the server side
     * of a provider call only: do not put the array in a response, a log or an exception message. Needs `security.manage`.
     *
     * @template T
     * @param \Closure(array<string,string>): T $use
     * @return T
     */
    public function withSecrets(?int $actorUserId, int $clientId, string $provider, \Closure $use): mixed
    {
        $this->requireWrite($actorUserId, $clientId, $provider);
        $row = $this->sql->one('SELECT secrets_enc FROM security_integration WHERE client_id = ? AND provider = ?', [$clientId, $provider]);

        return $use($this->open(is_string($row['secrets_enc'] ?? null) ? $row['secrets_enc'] : null, $clientId, $provider));
    }

    /**
     * Like {@see withSecrets()} for the connection that applies to the client: its own secrets, else the global ones. `$use` gets an empty array when neither
     * exists. Needs `security.manage` on the client.
     *
     * @template T
     * @param \Closure(array<string,string>): T $use
     * @return T
     */
    public function withSecretsFor(?int $actorUserId, int $clientId, string $provider, \Closure $use): mixed
    {
        $this->access->require($actorUserId, SecurityAbility::MANAGE, $clientId);
        $row = $this->sql->one('SELECT client_id, secrets_enc FROM security_integration WHERE client_id IN (?, ?) AND provider = ? ORDER BY client_id DESC LIMIT 1', [$clientId, self::GLOBAL_CLIENT_ID, $provider]);

        return $use($row === null ? [] : $this->open(is_string($row['secrets_enc'] ?? null) ? $row['secrets_enc'] : null, (int) $row['client_id'], $provider));
    }

    /**
     * The connection that applies to the client, settings and secrets taken from **one row read once**: a save between two reads can never pair one
     * connection's address with another's secrets. `$use` gets the integration and its opened secrets, or `(null, [])` when there is none. Needs `security.view`
     * and `security.manage` on the client.
     *
     * @template T
     * @param \Closure(?SecurityIntegration, array<string,string>): T $use
     * @return T
     */
    public function withConnectionFor(?int $actorUserId, int $clientId, string $provider, \Closure $use): mixed
    {
        if ($clientId <= 0) {
            return $use(null, []);
        }
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $this->access->require($actorUserId, SecurityAbility::MANAGE, $clientId);
        $row = $this->sql->one('SELECT * FROM security_integration WHERE client_id IN (?, ?) AND provider = ? ORDER BY client_id DESC LIMIT 1', [$clientId, self::GLOBAL_CLIENT_ID, $provider]);
        if ($row === null) {
            return $use(null, []);
        }

        return $use($this->hydrate($row), $this->open(is_string($row['secrets_enc'] ?? null) ? $row['secrets_enc'] : null, (int) $row['client_id'], $provider));
    }

    public static function context(int $clientId, string $provider): string
    {
        return "security_integration:$clientId:$provider:secrets";
    }

    /** @param array<string,mixed> $row */
    private function hydrate(array $row): SecurityIntegration
    {
        $client = (int) $row['client_id'];
        $settings = json_decode((string) ($row['settings_json'] ?? ''), true);

        return new SecurityIntegration(
            (int) $row['id'],
            $client,
            (string) $row['provider'],
            (int) $row['enabled'] === 1,
            is_array($settings) ? $settings : [],
            $this->namesOf(is_string($row['secrets_enc'] ?? null) ? $row['secrets_enc'] : null, $client, (string) $row['provider']),
            (string) $row['updated_at'],
            isset($row['row_version']) ? (int) $row['row_version'] : null,
        );
    }

    /** @return list<string> */
    private function namesOf(?string $enc, int $clientId, string $provider): array
    {
        return array_keys($this->open($enc, $clientId, $provider));
    }

    /** @return array<string,string> */
    private function open(?string $enc, int $clientId, string $provider): array
    {
        if ($enc === null || $enc === '') {
            return [];
        }
        try {
            $d = json_decode($this->envelope->open($enc, self::context($clientId, $provider)), true);
        } catch (\Throwable) {
            return [];
        }

        return is_array($d) ? array_map('strval', $d) : [];
    }

    /** `security.manage` on the client; for the global row also the role-level `security.manage` and, for Wazuh, `wazuh.manager.edit` (subject client 0). */
    private function requireWrite(?int $actorUserId, int $clientId, string $provider): void
    {
        $this->access->require($actorUserId, SecurityAbility::MANAGE, $clientId);
        $this->access->requireAdministrator($actorUserId, $clientId, $this->roles);
        if ($clientId === self::GLOBAL_CLIENT_ID && $provider === 'wazuh') {
            $this->access->require($actorUserId, SecurityAbility::WAZUH_MANAGER_EDIT, $clientId);
        }
    }

    /**
     * A connection was created, removed or moved to another address: what was derived from the old one (Wazuh agent links and the findings imported through
     * them, the stored sync result) ends here. A client's own connection ends that client's links; the company-wide one ends the links of every client that uses it.
     */
    private function connectionChanged(string $provider, int $clientId): void
    {
        if ($provider !== 'wazuh') {
            return;
        }
        $purge = new Wazuh\WazuhLinkPurger($this->sql, $this->audit);
        if ($clientId === self::GLOBAL_CLIENT_ID) {
            $purge->purgeCompanyWide();
        } else {
            $purge->purgeClient($clientId);
        }
        $purge->forgetState($clientId);
        (new Wazuh\WazuhAgentSnapshotStore($this->sql))->forgetScope($clientId);   // its stored agent list goes too
    }

    private function assertKey(int $clientId, string $provider): void
    {
        if ($clientId < 0 || preg_match(ProviderRegistry::TOKEN_RE, $provider) !== 1) {
            throw new \InvalidArgumentException('A security integration needs a client (or 0 for the company-wide one) and a provider token.');
        }
    }
}
