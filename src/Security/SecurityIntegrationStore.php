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
 * @api
 */
final class SecurityIntegrationStore
{
    private readonly SecurityAccess $access;

    public function __construct(
        private readonly Sql $sql,
        private readonly EnvelopeInterface $envelope,
        private readonly SecurityAudit $audit = new SecurityAudit(),
        ?AccessPolicyInterface $policy = null,
    ) {
        $this->access = new SecurityAccess($policy);
    }

    /**
     * Creates or updates the connection. `$enabled` null keeps the stored state (a new integration starts enabled); `$secrets` null keeps the stored secrets; an array replaces them (a name with value null or '' is removed).
     *
     * @param array<string,mixed> $settings non-secret
     * @param array<string,string|null>|null $secrets
     */
    public function save(?int $actorUserId, int $clientId, string $provider, array $settings, ?array $secrets = null, ?bool $enabled = null): SecurityIntegration
    {
        $this->access->require($actorUserId, SecurityAbility::MANAGE, $clientId);
        $this->assertKey($clientId, $provider);
        $now = $this->sql->utcNow();
        $row = $this->sql->one('SELECT id, enabled, secrets_enc FROM security_integration WHERE client_id = ? AND provider = ?', [$clientId, $provider]);
        $settingsJson = (string) json_encode($settings === [] ? new \stdClass() : $settings, JSON_UNESCAPED_SLASHES);
        $secretNames = [];
        if ($secrets !== null) {
            $merged = array_filter($secrets, static fn ($v): bool => is_string($v) && $v !== '');
            $secretNames = array_keys($merged);
            $enc = $merged === [] ? null : $this->envelope->seal((string) json_encode($merged), self::context($clientId, $provider));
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
        } else {
            $id = (int) $row['id'];
            $was = (int) ($row['enabled'] ?? 1) === 1;
            $enabled ??= $was;
            $this->sql->run(
                'UPDATE security_integration SET enabled = ?, settings_json = ?, secrets_enc = ?, updated_by = ?, updated_at = ? WHERE id = ? AND client_id = ?',
                [$enabled ? 1 : 0, $settingsJson, $enc, $actorUserId, $now, $id, $clientId]
            );
            $this->audit->record(SecurityAudit::INTEGRATION_UPDATED, $actorUserId, 'security_integration', $id, "Security integration $provider updated", ['client_id' => $clientId, 'provider' => $provider, 'secrets_replaced' => $secrets !== null, 'secret_names' => $secretNames, 'enabled' => $enabled] + ($was !== $enabled ? ['enabled_changed' => true, 'enabled_was' => $was] : []));
        }

        return new SecurityIntegration($id, $clientId, $provider, $enabled, $settings, $secretNames, $now);
    }

    public function get(?int $actorUserId, int $clientId, string $provider): ?SecurityIntegration
    {
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $row = $this->sql->one('SELECT * FROM security_integration WHERE client_id = ? AND provider = ?', [$clientId, $provider]);

        return $row === null ? null : $this->hydrate($row);
    }

    /** @return list<SecurityIntegration> */
    public function list(?int $actorUserId, int $clientId): array
    {
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);

        return array_map($this->hydrate(...), $this->sql->all('SELECT * FROM security_integration WHERE client_id = ? ORDER BY provider', [$clientId]));
    }

    public function delete(?int $actorUserId, int $clientId, string $provider): bool
    {
        $this->access->require($actorUserId, SecurityAbility::MANAGE, $clientId);
        $row = $this->sql->one('SELECT id FROM security_integration WHERE client_id = ? AND provider = ?', [$clientId, $provider]);
        if ($row === null) {
            return false;
        }
        $this->sql->run('DELETE FROM security_integration WHERE id = ? AND client_id = ?', [(int) $row['id'], $clientId]);
        $this->audit->record(SecurityAudit::INTEGRATION_DELETED, $actorUserId, 'security_integration', (int) $row['id'], "Security integration $provider deleted", ['client_id' => $clientId, 'provider' => $provider]);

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
        $this->access->require($actorUserId, SecurityAbility::MANAGE, $clientId);
        $row = $this->sql->one('SELECT secrets_enc FROM security_integration WHERE client_id = ? AND provider = ?', [$clientId, $provider]);

        return $use($this->open(is_string($row['secrets_enc'] ?? null) ? $row['secrets_enc'] : null, $clientId, $provider));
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

    private function assertKey(int $clientId, string $provider): void
    {
        if ($clientId <= 0 || preg_match(ProviderRegistry::TOKEN_RE, $provider) !== 1) {
            throw new \InvalidArgumentException('A security integration needs a client and a provider token.');
        }
    }
}
