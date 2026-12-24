<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Http;

use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Device\DeviceRepository;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\AppsToUpdate\AppsQuery;
use RivetCore\Security\ClamAv\ClamAvService;
use RivetCore\Security\ClamAv\QuarantineRecord;
use RivetCore\Security\ClamAv\QuarantineStatus;
use RivetCore\Security\ClamAv\QuarantineStore;
use RivetCore\Security\ClamAv\ScanRequest;
use RivetCore\Security\FindingStatus;
use RivetCore\Security\HealthStatus;
use RivetCore\Security\ProviderRegistry;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityDeviceStateStore;
use RivetCore\Security\SecurityFinding;
use RivetCore\Security\SecurityFindingStore;
use RivetCore\Security\SecurityIntegration;
use RivetCore\Security\SecurityIntegrationException;
use RivetCore\Security\SecurityIntegrationStore;
use RivetCore\Security\Severity;
use RivetCore\Security\Wazuh\WazuhAgent;
use RivetCore\Security\Wazuh\WazuhException;
use RivetCore\Security\Wazuh\WazuhGroup;
use RivetCore\Security\Wazuh\WazuhManagement;

/**
 * Security management routes of the technician REST API: provider integrations, findings, device security state, ClamAV and Wazuh. {@see TechnicianApi} hands them
 * over after its own authentication and module checks. Every route is gated by its switch (404 `disabled`), the caller's `rmm.device.view`, the client scope (404, the
 * same as a missing client) and the Security ability on the client (403). Secrets are write-only: no response, audit entry or error ever holds one. The exact
 * request and response JSON of every route is in docs/modules/security-api.md.
 *
 *   GET|POST     security_integrations                      list, create (client_id; provider, settings, secrets, enabled)
 *   GET|PUT|DELETE security_integrations/{provider}         read, update, delete (the Wazuh read adds `sync_state`: the last sync's result, or null)
 *   POST         security_integrations/{provider}/test      test the connection (the provider's health answer)
 *   GET          security_findings                          list (status and kind: one or several, comma-separated; provider, min_severity, device_id, limit, offset; with `total`)
 *   POST         security_findings/{id}/status              change a finding's status
 *   GET          security_state                             the security state of one device (device_id)
 *   GET          security_state/devices                     device state per provider across the client (provider, health, limit, offset) with coverage
 *   POST         clamav/devices/{id}/scan|status            queue a scan or a status read
 *   POST         clamav/jobs/{job_id}/cancel                cancel a scan that has not started
 *   GET          clamav/quarantine                          list quarantine records
 *   GET          clamav/scans                               ClamAV job history (device_id, kind, state, limit, offset)
 *   POST         clamav/findings/{id}/quarantine            quarantine the file a finding names (the path is the finding's, never the request's)
 *   POST         clamav/quarantine/{id}/restore|false_positive|delete
 *   GET          security_apps                              apps that need updating (from the stored Wazuh packages): per app over the computers the caller may see (client_id, severity, fix, q, sort, dir, limit, offset)
 *   GET          security_apps/devices/{id}                 the same rows for one computer (client_id)
 *   GET          security_apps/cves                         the CVE ids of one app on one computer (client_id, device_id, name, type, version)
 *   GET          wazuh/agents|groups                        read the manager (client_id)
 *   GET          wazuh/agent_overview                       the agents, their groups and the groups' counts of several clients in one answer, from the list the last sync stored (client_ids=1,2 or none = every client the caller may see; refresh=1 asks the manager live)
 *   POST         wazuh/sync|groups                          link agents to devices, create a group
 *   POST         wazuh/sync_now                             sync one connection now: health, agents, findings (client_id, or scope=global)
 *   POST         wazuh/devices/{id}/unlink                  end a device's agent link (client_id)
 *   GET          wazuh/suggestions                          name matches of the company-wide connection that wait for a person (administrator); ?state=rejected lists the pairs a person decided against (rejected or unlinked), which `confirm` links again
 *   POST         wazuh/suggestions/{id}/confirm|reject      link or decline a suggestion
 *   GET          wazuh/hidden_links                         links that are hidden until a person decides (administrator; ?client_id= narrows)
 *   POST         wazuh/hidden_links/{device_id}/restore|discard   confirm or end a hidden link (client_id in the body)
 *   POST         wazuh/devices/{id}/link                    link a computer to an agent by hand (administrator; client_id and agent_id in the body): the way out when a restore or confirm is refused
 *   POST         wazuh/accept_rebuild                       accept the manager's state after a hold ({client_id}: 0 or none is the company-wide connection)
 *   GET|PUT      wazuh/group_mappings[/{group}]             Wazuh group to client mapping of the company-wide connection
 *   POST         wazuh/groups/{name}/assign                 put a linked device's agent into a group
 *
 * @api
 */
final class SecurityIntegrationApi
{
    /** First path segments that are not a device id and belong here. */
    /** The job states a history filter accepts. */
    private const JOB_STATES = ['queued', 'running', 'succeeded', 'failed', 'timed_out', 'cancelled', 'expired', 'refused'];

    public const FLEET = ['security_integrations', 'security_findings', 'security_state', 'clamav', 'wazuh'];

    /** First path segment of the apps-to-update list, kept apart from {@see FLEET} so that constant's value is unchanged. */
    public const APPS = ['security_apps'];

    /**
     * @param \Closure():ProviderRegistry $registry
     * @param \Closure():?SecurityIntegrationStore $integrations null when the edition passed no envelope (secrets cannot be sealed)
     * @param \Closure():SecurityFindingStore $findings
     * @param \Closure():SecurityDeviceStateStore $states
     * @param \Closure():ClamAvService $clamav
     * @param \Closure():QuarantineStore $quarantine
     * @param \Closure():?WazuhManagement $wazuh
     * @param \Closure():?\RivetCore\Security\Wazuh\WazuhScheduledSync|null $wazuhSync the Wazuh sync (`POST wazuh/sync_now`)
     * @param \Closure():?\RivetCore\Security\AppsToUpdate\AppsToUpdateSource|null $apps the "apps to update" list (`security_apps`)
     */
    public function __construct(
        private readonly SecurityHttp $http,
        private readonly RmmSettings $settings,
        private readonly DeviceRepository $devices,
        private readonly Sql $sql,
        private readonly \Closure $registry,
        private readonly \Closure $integrations,
        private readonly \Closure $findings,
        private readonly \Closure $states,
        private readonly \Closure $clamav,
        private readonly \Closure $quarantine,
        private readonly \Closure $wazuh,
        private readonly ?\RivetCore\Security\SecurityRoleResolver $roles = null,
        private readonly ?\Closure $wazuhSync = null,
        private readonly ?\Closure $apps = null,
    ) {
    }

    /** @param list<string> $seg */
    public function fleet(RmmRequest $req, RmmPrincipal $who, array $seg): RmmResponse
    {
        $method = strtoupper($req->method);
        $rest = array_slice($seg, 1);

        return match ($seg[0]) {
            'security_integrations' => $this->integrationRoute($req, $who, $method, $rest),
            'security_findings' => $this->findingRoute($req, $who, $method, $rest),
            'security_state' => $this->stateRoute($req, $who, $method, $rest),
            'clamav' => $this->clamavRoute($req, $who, $method, $rest),
            'wazuh' => $this->wazuhRoute($req, $who, $method, $rest),
            'security_apps' => $this->appsRoute($req, $who, $method, $rest),
            default => SecurityHttp::notFound(),
        };
    }

    // ------------------------------------------------------------------ integrations

    /** @param list<string> $rest */
    private function integrationRoute(RmmRequest $req, RmmPrincipal $who, string $method, array $rest): RmmResponse
    {
        $f = ['security_providers'];
        $provider = $rest[0] ?? null;
        if ($provider !== null && preg_match(ProviderRegistry::TOKEN_RE, $provider) !== 1) {
            return $this->afterGate($who, $f, SecurityHttp::notFound());
        }
        $sub = $rest[1] ?? null;
        if (count($rest) > 2 || ($sub !== null && $sub !== 'test')) {
            return $this->afterGate($who, $f, SecurityHttp::notFound());
        }
        if ($provider === null) {
            if ($method === 'GET') {
                return $this->listIntegrations($req, $who, $f);
            }

            return $method === 'POST' ? $this->createIntegration($req, $who, $f) : $this->afterGate($who, $f, SecurityHttp::methodNotAllowed());
        }
        if ($sub === 'test') {
            return $method === 'POST' ? $this->testIntegration($req, $who, $f, $provider) : $this->afterGate($who, $f, SecurityHttp::methodNotAllowed());
        }

        return match ($method) {
            'GET' => $this->getIntegration($req, $who, $f, $provider),
            'PUT', 'PATCH' => $this->updateIntegration($req, $who, $f, $provider),
            'DELETE' => $this->deleteIntegration($req, $who, $f, $provider),
            default => $this->afterGate($who, $f, SecurityHttp::methodNotAllowed()),
        };
    }

    /**
     * Like {@see SecurityHttp::enter()}, but `?scope=global` (the company-wide connection) needs no client_id and returns client 0. Reading it needs
     * `security.view` at the role level; writing it needs `security.manage` (and for Wazuh `wazuh.manager.edit`) and the highest role.
     *
     * @param list<string> $f
     * @return array{0:?RmmResponse,1:int,2:array<string,mixed>}
     */
    private function begin(RmmRequest $req, RmmPrincipal $who, array $f, string $ability, bool $withBody = false, ?string $provider = null): array
    {
        if (($req->query['scope'] ?? '') !== 'global') {
            return $this->http->enter($req, $who, $f, $ability, null, $withBody);
        }
        if (($gate = $this->http->gate($who, $f)) !== null) {
            return [$gate, 0, []];
        }
        $in = [];
        if ($withBody) {
            [$in, $bad] = SecurityHttp::body($req);
            if ($bad !== null) {
                return [$bad, 0, []];
            }
        }
        $provider ??= is_string($in['provider'] ?? null) ? $in['provider'] : null;
        if (!$this->http->can($who->userId, $ability, SecurityIntegrationStore::GLOBAL_CLIENT_ID)) {
            return [SecurityHttp::json(403, ['error' => 'Your role cannot do that.', 'code' => 'forbidden']), 0, []];
        }
        if ($ability === SecurityAbility::MANAGE) {
            if ($provider === 'wazuh' && !$this->http->can($who->userId, SecurityAbility::WAZUH_MANAGER_EDIT, SecurityIntegrationStore::GLOBAL_CLIENT_ID)) {
                return [SecurityHttp::json(403, ['error' => 'Your role cannot do that.', 'code' => 'forbidden']), 0, []];
            }
            if ($this->roles === null || $this->roles->roleOf($who->userId, SecurityIntegrationStore::GLOBAL_CLIENT_ID) !== 'super_admin') {
                return [SecurityHttp::json(403, ['error' => 'Only a super admin can change the company-wide connection.', 'code' => 'forbidden']), 0, []];
            }
        }

        return [null, SecurityIntegrationStore::GLOBAL_CLIENT_ID, $in];
    }

    /** @param list<string> $f */
    private function afterGate(RmmPrincipal $who, array $f, RmmResponse $answer): RmmResponse
    {
        return $this->http->gate($who, $f) ?? $answer;
    }

    /** @param list<string> $f */
    private function listIntegrations(RmmRequest $req, RmmPrincipal $who, array $f): RmmResponse
    {
        [$stop, $client] = $this->begin($req, $who, $f, SecurityAbility::VIEW);
        if ($stop !== null) {
            return $stop;
        }
        $store = ($this->integrations)();
        if ($store === null) {
            return self::notConfigured();
        }

        return SecurityHttp::guard(function () use ($store, $who, $client): RmmResponse {
            $body = ['items' => array_map(self::integration(...), $store->list($who->userId, $client))];
            if ($client > 0) {
                // the company-wide connections this client uses because it has no row of its own for that provider
                $body['inherited'] = array_map(fn (SecurityIntegration $i): array => $this->shown($i, $who, $client), array_values(array_filter($store->listEffective($who->userId, $client), static fn (SecurityIntegration $i): bool => $i->isGlobal())));
            }

            return SecurityHttp::json(200, $body);
        });
    }

    /** @param list<string> $f */
    private function getIntegration(RmmRequest $req, RmmPrincipal $who, array $f, string $provider): RmmResponse
    {
        [$stop, $client] = $this->begin($req, $who, $f, SecurityAbility::VIEW);
        if ($stop !== null) {
            return $stop;
        }
        $store = ($this->integrations)();
        if ($store === null) {
            return self::notConfigured();
        }

        $effective = $client > 0 && ($req->query['effective'] ?? '') === '1';

        return SecurityHttp::guard(function () use ($store, $who, $client, $provider, $effective): RmmResponse {
            $i = $effective ? $store->forClient($who->userId, $client, $provider) : $store->get($who->userId, $client, $provider);
            if ($i === null) {
                return SecurityHttp::notFound();
            }
            $body = $this->shown($i, $who, $client);
            if ($provider === 'wazuh') {
                // the result of the last sync, under the same view check as above; a client using the company-wide connection sees only its own numbers
                $body['sync_state'] = ($this->wazuh)()?->syncState($who->userId, $client);
            }

            return SecurityHttp::json(200, $body);
        });
    }

    /** @param list<string> $f */
    private function createIntegration(RmmRequest $req, RmmPrincipal $who, array $f): RmmResponse
    {
        [$stop, $client, $in] = $this->begin($req, $who, $f, SecurityAbility::MANAGE, true);
        if ($stop !== null) {
            return $stop;
        }
        $store = ($this->integrations)();
        if ($store === null) {
            return self::notConfigured();
        }
        $provider = $in['provider'] ?? null;
        if (!is_string($provider) || preg_match(ProviderRegistry::TOKEN_RE, $provider) !== 1) {
            return SecurityHttp::json(422, ['error' => 'provider is a lower-case token.', 'code' => 'invalid']);
        }

        return SecurityHttp::guard(function () use ($store, $who, $client, $provider, $in): RmmResponse {
            $store->requireAdministrator($who->userId, $client);
            if ($store->get($who->userId, $client, $provider) !== null) {
                return SecurityHttp::json(409, ['error' => $client === 0 ? 'The company-wide connection for that provider already exists; update it instead.' : 'This client already has that integration; update it instead.', 'code' => 'conflict']);
            }

            return $this->save($store, $who, $client, $provider, $in, [], 201);
        });
    }

    /** @param list<string> $f */
    private function updateIntegration(RmmRequest $req, RmmPrincipal $who, array $f, string $provider): RmmResponse
    {
        [$stop, $client, $in] = $this->begin($req, $who, $f, SecurityAbility::MANAGE, true, $provider);
        if ($stop !== null) {
            return $stop;
        }
        $store = ($this->integrations)();
        if ($store === null) {
            return self::notConfigured();
        }

        return SecurityHttp::guard(function () use ($store, $who, $client, $provider, $in): RmmResponse {
            $store->requireAdministrator($who->userId, $client);
            $current = $store->get($who->userId, $client, $provider);
            if ($current === null) {
                return SecurityHttp::notFound();
            }

            return $this->save($store, $who, $client, $provider, $in, $current->settings, 200, $current);
        });
    }

    /**
     * The shared write: split the fields by the provider's schema (a field the schema marks secret is sealed, anything unknown is refused), let the provider
     * validate, then store. `secrets` on an update is a merge (a name with a null or empty value is removed); the values are only ever held here to be sealed.
     *
     * @param array<string,mixed> $in
     * @param array<string,mixed> $currentSettings
     */
    private function save(SecurityIntegrationStore $store, RmmPrincipal $who, int $client, string $provider, array $in, array $currentSettings, int $status, ?SecurityIntegration $current = null): RmmResponse
    {
        $p = ($this->registry)()->enabled($this->settings->features())[$provider] ?? null;
        if ($p === null) {
            return SecurityHttp::json(404, ['error' => 'That provider is not enabled.', 'code' => 'disabled']);
        }
        $schema = $p->configSchema();
        $settings = $in['settings'] ?? null;
        $secrets = $in['secrets'] ?? null;
        $expected = $current?->version;
        if (array_key_exists('version', $in)) {
            if (!is_int($in['version'])) {
                return SecurityHttp::json(422, ['error' => 'version is the version number the caller read.', 'code' => 'invalid']);
            }
            $expected = $in['version'];   // the version the caller read, not the one read a moment ago
        }
        if (($settings !== null && !is_array($settings)) || ($secrets !== null && !is_array($secrets)) || (isset($in['enabled']) && !is_bool($in['enabled']))) {
            return SecurityHttp::json(422, ['error' => 'settings and secrets are objects, enabled is true or false.', 'code' => 'invalid']);
        }
        foreach ((array) $settings as $name => $v) {
            if (!isset($schema[$name]) || !empty($schema[$name]['secret']) || (!is_scalar($v) && !is_array($v) && $v !== null)) {
                return SecurityHttp::json(422, ['error' => "Unknown or secret setting '" . self::safeName((string) $name) . "'; send secrets in 'secrets'.", 'code' => 'invalid']);
            }
        }
        foreach ((array) $secrets as $name => $v) {
            if (!isset($schema[$name]) || empty($schema[$name]['secret']) || ($v !== null && !is_string($v))) {
                return SecurityHttp::json(422, ['error' => "'" . self::safeName((string) $name) . "' is not a secret field of this provider.", 'code' => 'invalid']);
            }
        }
        $newSettings = $settings ?? $currentSettings;
        // allowed_networks widens the outbound URL policy to private ranges (the test route would then probe them): only a super admin may change it.
        $norm = static fn (mixed $v): array => is_array($v) ? array_values(array_map('strval', array_filter($v, 'is_scalar'))) : [];
        if (isset($schema['allowed_networks']) && $norm($newSettings['allowed_networks'] ?? null) !== $norm($currentSettings['allowed_networks'] ?? null)
            && ($this->roles === null || $this->roles->roleOf($who->userId, $client) !== 'super_admin')) {
            return SecurityHttp::json(403, ['error' => 'Only a super admin can change the networks an integration may reach.', 'code' => 'forbidden']);
        }
        // A changed manager, indexer or CA address never inherits the stored secrets: each of them must be sent again (null removes one), else nothing is saved.
        $moved = $current !== null && SecurityIntegrationStore::addressChanged($currentSettings, (array) $newSettings);
        if ($moved) {
            $missing = array_values(array_filter($current->secretNames, static fn (string $n): bool => !array_key_exists($n, (array) $secrets)));
            if ($missing !== []) {
                return SecurityHttp::json(422, ['error' => SecurityIntegrationException::secretsRequired()->getMessage(), 'code' => SecurityIntegrationException::SECRETS_REQUIRED, 'required_secrets' => $missing]);
            }
        }
        $merged = null;
        if ($secrets !== null) {
            $held = [];
            if ($current !== null && !$moved) {
                $held = $store->withSecrets($who->userId, $client, $provider, static fn (array $s): array => $s);
            }
            $merged = array_merge($held, $secrets);
        }
        $problems = $p->validate($newSettings + (array) $merged);
        if ($problems !== []) {
            return SecurityHttp::json(422, ['error' => 'The settings are not valid.', 'code' => 'invalid', 'problems' => $problems]);
        }
        $i = $store->save($who->userId, $client, $provider, $newSettings, $merged, isset($in['enabled']) ? (bool) $in['enabled'] : null, $expected);

        return SecurityHttp::json($status, self::integration($i));
    }

    /** @param list<string> $f */
    private function deleteIntegration(RmmRequest $req, RmmPrincipal $who, array $f, string $provider): RmmResponse
    {
        [$stop, $client] = $this->begin($req, $who, $f, SecurityAbility::MANAGE, false, $provider);
        if ($stop !== null) {
            return $stop;
        }
        $store = ($this->integrations)();
        if ($store === null) {
            return self::notConfigured();
        }

        return SecurityHttp::guard(function () use ($store, $who, $client, $provider): RmmResponse {
            $store->requireAdministrator($who->userId, $client);

            return $store->delete($who->userId, $client, $provider) ? SecurityHttp::json(200, ['deleted' => true]) : SecurityHttp::notFound();
        });
    }

    /** @param list<string> $f */
    private function testIntegration(RmmRequest $req, RmmPrincipal $who, array $f, string $provider): RmmResponse
    {
        [$stop, $client] = $this->begin($req, $who, $f, SecurityAbility::MANAGE, true, $provider);
        if ($stop !== null) {
            return $stop;
        }
        $p = ($this->registry)()->enabled($this->settings->features())[$provider] ?? null;
        $store = ($this->integrations)();
        if ($p === null) {
            return SecurityHttp::json(404, ['error' => 'That provider is not enabled.', 'code' => 'disabled']);
        }
        if ($store === null) {
            return self::notConfigured();
        }

        return SecurityHttp::guard(function () use ($store, $p, $who, $client, $provider): RmmResponse {
            $store->requireAdministrator($who->userId, $client);   // the test sends the stored passwords to the stored address
            if ($client === SecurityIntegrationStore::GLOBAL_CLIENT_ID) {
                // the company-wide connection is probed through a client it serves (its answer is the same for all of them)
                $served = $store->get($who->userId, $client, $provider) === null ? null : $store->servedClients($provider);
                if ($served === null) {
                    return SecurityHttp::notFound();
                }
                if ($served === []) {
                    return SecurityHttp::json(200, ['provider' => $provider, 'status' => 'unknown', 'ok' => false, 'message' => 'No client uses the company-wide connection yet, so there is nothing to test it with.', 'checked_at' => SecurityHttp::time(new \DateTimeImmutable('now', new \DateTimeZone('UTC')))]);
                }
                $client = $served[0];
            } elseif ($store->forClient($who->userId, $client, $provider) === null) {
                return SecurityHttp::notFound();
            }
            $h = $p instanceof \RivetCore\Security\DetailedSharedHealthProvider ? $p->sharedHealth($client) : $p->health($client);   // the administrator sees the full answer

            return SecurityHttp::json(200, ['provider' => $provider, 'status' => $h->status->value, 'ok' => $h->isOk(), 'message' => $h->message, 'checked_at' => SecurityHttp::time($h->checkedAt ?? new \DateTimeImmutable('now', new \DateTimeZone('UTC')))]);
        });
    }

    // ------------------------------------------------------------------ findings and device state

    /** @param list<string> $rest */
    private function findingRoute(RmmRequest $req, RmmPrincipal $who, string $method, array $rest): RmmResponse
    {
        $f = ['security_providers'];
        if ($rest === []) {
            if ($method !== 'GET') {
                return $this->afterGate($who, $f, SecurityHttp::methodNotAllowed());
            }
            [$stop, $client] = $this->http->enter($req, $who, $f, SecurityAbility::VIEW);
            if ($stop !== null) {
                return $stop;
            }
            $min = $req->query['min_severity'] ?? null;
            $device = $req->query['device_id'] ?? null;
            $min = is_string($min) && $min !== '' ? Severity::tryFrom($min) : null;
            $statuses = [];
            $bad = false;
            foreach (explode(',', (string) ($req->query['status'] ?? '')) as $name) {
                if ($name === '') {
                    continue;
                }
                $one = FindingStatus::tryFrom($name);
                $one === null ? $bad = true : $statuses[$one->value] = $one;
            }
            $kinds = [];
            foreach (explode(',', (string) ($req->query['kind'] ?? '')) as $k) {
                if ($k === '') {
                    continue;
                }
                preg_match('/^[a-z][a-z0-9_]{0,63}$/D', $k) === 1 ? $kinds[$k] = $k : $bad = true;
            }
            $provider = (string) ($req->query['provider'] ?? '');
            $offsetIn = (string) ($req->query['offset'] ?? '');
            if ($bad || count($kinds) > 20 || (isset($req->query['min_severity']) && $req->query['min_severity'] !== '' && $min === null) || ($device !== null && $device !== '' && SecurityHttp::id((string) $device) === null)
                || ($provider !== '' && preg_match(ProviderRegistry::TOKEN_RE, $provider) !== 1) || ($offsetIn !== '' && (preg_match('/^[0-9]{1,7}$/D', $offsetIn) !== 1 || (int) $offsetIn > 1000000))) {
                return SecurityHttp::json(422, ['error' => 'status, kind, provider, min_severity, device_id or offset is not valid.', 'code' => 'invalid']);
            }
            $limit = max(1, min(SecurityFindingStore::MAX_LIST, (int) ($req->query['limit'] ?? 100)));
            $offset = (int) $offsetIn;

            return SecurityHttp::guard(function () use ($who, $client, $statuses, $kinds, $min, $device, $provider, $limit, $offset): RmmResponse {
                $page = ($this->findings)()->page($who->userId, $client, array_values($kinds), array_values($statuses), $min, $device === null || $device === '' ? null : (int) $device, $provider === '' ? null : $provider, $limit, $offset);

                return SecurityHttp::json(200, ['items' => array_map(self::finding(...), $page['items']), 'total' => $page['total'], 'limit' => $limit, 'offset' => $offset]);
            });
        }
        $id = SecurityHttp::id($rest[0]);
        if ($id === null || ($rest[1] ?? null) !== 'status' || count($rest) > 2) {
            return $this->afterGate($who, $f, SecurityHttp::notFound());
        }
        if ($method !== 'POST') {
            return $this->afterGate($who, $f, SecurityHttp::methodNotAllowed());
        }
        [$stop, $client, $in] = $this->http->enter($req, $who, $f, SecurityAbility::MANAGE, null, true);
        if ($stop !== null) {
            return $stop;
        }
        $to = is_string($in['status'] ?? null) ? FindingStatus::tryFrom($in['status']) : null;
        if ($to === null) {
            return SecurityHttp::json(422, ['error' => 'status is one of open, acknowledged, resolved, ignored.', 'code' => 'invalid']);
        }

        return SecurityHttp::guard(function () use ($who, $client, $id, $to): RmmResponse {
            $store = ($this->findings)();
            if ($store->get($who->userId, $client, $id) === null) {
                return SecurityHttp::notFound();
            }
            $changed = $store->setStatus($who->userId, $client, $id, $to);

            return SecurityHttp::json(200, ['id' => $id, 'status' => $to->value, 'changed' => $changed]);
        });
    }

    /** @param list<string> $rest */
    private function stateRoute(RmmRequest $req, RmmPrincipal $who, string $method, array $rest): RmmResponse
    {
        $f = ['security_providers'];
        if ($rest !== [] && $rest !== ['devices']) {
            return $this->afterGate($who, $f, SecurityHttp::notFound());
        }
        if ($method !== 'GET') {
            return $this->afterGate($who, $f, SecurityHttp::methodNotAllowed());
        }
        [$stop, $client] = $this->http->enter($req, $who, $f, SecurityAbility::VIEW);
        if ($stop !== null) {
            return $stop;
        }
        if ($rest === ['devices']) {
            return $this->listDeviceStates($req, $who, $client);
        }
        $device = SecurityHttp::id((string) ($req->query['device_id'] ?? ''));
        if ($device === null) {
            return SecurityHttp::json(422, ['error' => 'device_id is required.', 'code' => 'invalid']);
        }
        if ($this->sql->val('SELECT device_id FROM endpoint_agent_devices WHERE device_id = ? AND client_id = ?', [$device, $client]) === null) {
            return SecurityHttp::notFound();   // a device of another client is the same answer as a missing one
        }

        return SecurityHttp::guard(function () use ($who, $client, $device): RmmResponse {
            $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
            $items = [];
            foreach (($this->states)()->forDevice($who->userId, $client, $device) as $s) {
                $items[] = ['provider' => $s->provider, 'installed_version' => $s->installedVersion, 'service_health' => $s->serviceHealth->value,
                    'signatures_updated_at' => SecurityHttp::time($s->signaturesUpdatedAt), 'signatures_age_seconds' => $s->signatureAgeSeconds($now),
                    'rules_updated_at' => SecurityHttp::time($s->rulesUpdatedAt), 'rules_age_seconds' => $s->rulesAgeSeconds($now), 'last_seen' => SecurityHttp::time($s->lastSeen)];
            }

            return SecurityHttp::json(200, ['client_id' => $client, 'device_id' => $device, 'items' => $items]);
        });
    }

    /** @return list<int>|null [limit, offset] */
    private static function paging(RmmRequest $req): ?array
    {
        return SecurityHttp::paging($req);
    }

    private function listDeviceStates(RmmRequest $req, RmmPrincipal $who, int $client): RmmResponse
    {
        $provider = $req->query['provider'] ?? '';
        $healthIn = $req->query['health'] ?? '';
        $health = $healthIn !== '' ? HealthStatus::tryFrom($healthIn) : null;
        $page = self::paging($req);
        if ($page === null || ($provider !== '' && preg_match(ProviderRegistry::TOKEN_RE, $provider) !== 1) || ($healthIn !== '' && $health === null)) {
            return SecurityHttp::json(422, ['error' => 'provider, health, limit or offset is not valid.', 'code' => 'invalid']);
        }

        return SecurityHttp::guard(function () use ($who, $client, $provider, $health, $page): RmmResponse {
            $store = ($this->states)();
            $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
            $r = $store->page($who->userId, $client, $provider === '' ? null : $provider, $health, $page[0], $page[1]);
            $items = [];
            foreach ($r['rows'] as ['state' => $s, 'hostname' => $host]) {
                $items[] = ['provider' => $s->provider, 'device_id' => $s->deviceId, 'hostname' => $host, 'installed_version' => $s->installedVersion, 'service_health' => $s->serviceHealth->value,
                    'signatures_updated_at' => SecurityHttp::time($s->signaturesUpdatedAt), 'signatures_age_seconds' => $s->signatureAgeSeconds($now),
                    'rules_updated_at' => SecurityHttp::time($s->rulesUpdatedAt), 'rules_age_seconds' => $s->rulesAgeSeconds($now), 'last_seen' => SecurityHttp::time($s->lastSeen)];
            }
            $cov = $store->coverage($who->userId, $client);
            $cov['by_provider'] = (object) $cov['by_provider'];
            $cov['providers'] = (object) $cov['providers'];

            return SecurityHttp::json(200, ['client_id' => $client, 'total' => $r['total'], 'limit' => $page[0], 'offset' => $page[1], 'items' => $items, 'coverage' => $cov]);
        });
    }

    // ------------------------------------------------------------------ ClamAV

    /** @param list<string> $rest */
    private function clamavRoute(RmmRequest $req, RmmPrincipal $who, string $method, array $rest): RmmResponse
    {
        $f = ['clamav'];
        $a = $rest[0] ?? null;
        $id = $rest[1] ?? null;
        $verb = $rest[2] ?? null;
        if ($a === 'quarantine' && $rest === ['quarantine']) {
            return $method === 'GET' ? $this->listQuarantine($req, $who, $f) : $this->afterGate($who, $f, SecurityHttp::methodNotAllowed());
        }
        if ($a === 'scans' && $rest === ['scans']) {
            return $method === 'GET' ? $this->listScans($req, $who, $f) : $this->afterGate($who, $f, SecurityHttp::methodNotAllowed());
        }
        if ($a === 'findings' && SecurityHttp::id($id) !== null && $verb === 'quarantine' && count($rest) === 3) {
            return $method === 'POST' ? $this->quarantineFinding($req, $who, $f, (int) $id) : $this->afterGate($who, $f, SecurityHttp::methodNotAllowed());
        }
        if ($a === 'devices' && SecurityHttp::id($id) !== null && in_array($verb, ['scan', 'status'], true) && count($rest) === 3) {
            return $method === 'POST' ? $this->deviceJob($req, $who, $f, (int) $id, (string) $verb) : $this->afterGate($who, $f, SecurityHttp::methodNotAllowed());
        }
        if ($a === 'jobs' && $id !== null && preg_match('/^[0-9a-f-]{36}$/D', $id) === 1 && $verb === 'cancel' && count($rest) === 3) {
            return $method === 'POST' ? $this->cancelScan($req, $who, $f, $id) : $this->afterGate($who, $f, SecurityHttp::methodNotAllowed());
        }
        if ($a === 'quarantine' && SecurityHttp::id($id) !== null && in_array($verb, ['restore', 'false_positive', 'delete'], true) && count($rest) === 3) {
            return $method === 'POST' ? $this->quarantineAction($req, $who, $f, (int) $id, (string) $verb) : $this->afterGate($who, $f, SecurityHttp::methodNotAllowed());
        }

        return $this->afterGate($who, $f, SecurityHttp::notFound());
    }

    /** @param list<string> $f */
    private function listQuarantine(RmmRequest $req, RmmPrincipal $who, array $f): RmmResponse
    {
        [$stop, $client] = $this->http->enter($req, $who, $f, SecurityAbility::VIEW);
        if ($stop !== null) {
            return $stop;
        }
        $status = isset($req->query['status']) && $req->query['status'] !== '' ? QuarantineStatus::tryFrom((string) $req->query['status']) : null;
        $device = isset($req->query['device_id']) && $req->query['device_id'] !== '' ? SecurityHttp::id((string) $req->query['device_id']) : null;
        if ((isset($req->query['status']) && $req->query['status'] !== '' && $status === null) || (isset($req->query['device_id']) && $req->query['device_id'] !== '' && $device === null)) {
            return SecurityHttp::json(422, ['error' => 'status or device_id is not valid.', 'code' => 'invalid']);
        }

        return SecurityHttp::guard(fn (): RmmResponse => SecurityHttp::json(200, ['items' => array_map(self::quarantine(...), ($this->quarantine)()->list($who->userId, $client, $status, $device, max(1, min(QuarantineStore::MAX_LIST, (int) ($req->query['limit'] ?? 100)))))]));
    }

    /** @param list<string> $f */
    private function listScans(RmmRequest $req, RmmPrincipal $who, array $f): RmmResponse
    {
        [$stop, $client] = $this->http->enter($req, $who, $f, SecurityAbility::VIEW);
        if ($stop !== null) {
            return $stop;
        }
        $device = $req->query['device_id'] ?? '';
        $kind = $req->query['kind'] ?? '';
        $state = $req->query['state'] ?? '';
        $page = self::paging($req);
        if ($page === null || ($device !== '' && SecurityHttp::id($device) === null) || ($kind !== '' && !in_array($kind, ['scan', 'status', 'quarantine'], true))
            || ($state !== '' && !in_array($state, self::JOB_STATES, true))) {
            return SecurityHttp::json(422, ['error' => 'device_id, kind, state, limit or offset is not valid.', 'code' => 'invalid']);
        }

        return SecurityHttp::guard(function () use ($who, $client, $device, $kind, $state, $page): RmmResponse {
            $r = ($this->clamav)()->history($who->userId, $client, $device === '' ? null : (int) $device, $kind === '' ? null : $kind, $state === '' ? null : $state, $page[0], $page[1]);
            $items = [];
            foreach ($r['rows'] as $row) {
                $items[] = self::scanRow($row);
            }

            return SecurityHttp::json(200, ['client_id' => $client, 'total' => $r['total'], 'limit' => $page[0], 'offset' => $page[1], 'items' => $items]);
        });
    }

    /** @param list<string> $f */
    private function quarantineFinding(RmmRequest $req, RmmPrincipal $who, array $f, int $findingId): RmmResponse
    {
        [$stop, $client, $in] = $this->http->enter($req, $who, $f, SecurityAbility::MANAGE, null, true);
        if ($stop !== null) {
            return $stop;
        }
        if (array_diff(array_keys($in), ['client_id']) !== []) {
            return SecurityHttp::json(422, ['error' => 'Only client_id is accepted: the path is the finding\'s own.', 'code' => 'invalid']);
        }

        return SecurityHttp::guard(function () use ($who, $client, $findingId): RmmResponse {
            $finding = ($this->findings)()->get($who->userId, $client, $findingId);
            $dev = $finding === null || $finding->deviceId === null ? null : $this->devices->find($finding->deviceId);
            if ($finding === null || ($finding->deviceId !== null && ($dev === null || (int) $dev['client_id'] !== $client))) {
                return SecurityHttp::notFound();
            }
            if ($dev === null) {
                return SecurityHttp::json(422, ['error' => 'That finding is not tied to a device.', 'code' => 'invalid']);
            }

            return self::queued(($this->clamav)()->requestQuarantineOfFinding($dev, $who->userId, $findingId));
        });
    }

    /**
     * @param array<string,mixed> $r
     * @return array<string,mixed>
     */
    private static function scanRow(array $r): array
    {
        $kind = substr((string) $r['type'], 7);
        $utc = static fn (mixed $v): ?string => is_string($v) && $v !== '' ? gmdate('Y-m-d\TH:i:s\Z', (int) strtotime($v . ' UTC')) : null;
        $scanned = $r['scanned_files'] === null ? null : (int) $r['scanned_files'];
        $infected = $r['infected_files'] === null ? null : (int) $r['infected_files'];
        $state = is_string($r['state'] ?? null) ? $r['state'] : null;
        // an applied scan always has a number of infected files; how many files were looked at is not reported by clamdscan
        $summary = $kind === 'scan' && $infected !== null ? ($scanned === null ? 'number of files not reported' : "$scanned files scanned") . ", $infected infected" : (is_string($r['result'] ?? null) ? (string) $r['result'] : ($state ?? ''));

        return ['id' => (string) $r['job_id'], 'device_id' => (int) $r['device_id'], 'kind' => $kind, 'source' => (string) $r['source'], 'state' => $state, 'result' => $r['result'] ?? null,
            'requested_at' => $utc($r['created_at'] ?? null), 'started_at' => $utc($r['started_at'] ?? null), 'finished_at' => $utc($r['finished_at'] ?? $r['ended_at'] ?? null),
            'scanned_files' => $scanned, 'infected_files' => $infected, 'summary' => $summary];
    }

    /**
     * The device row of a path id inside the caller's scope, or the 404 / 403 that refuses it.
     *
     * @return array{0:?RmmResponse,1:array<string,mixed>}
     */
    private function deviceFor(RmmPrincipal $who, int $deviceId, string $ability): array
    {
        $dev = $this->devices->find($deviceId);
        $client = $dev === null ? 0 : (int) $dev['client_id'];

        return [$this->http->scope($who, $client, $ability), $dev ?? []];
    }

    /** @param list<string> $f */
    private function deviceJob(RmmRequest $req, RmmPrincipal $who, array $f, int $deviceId, string $verb): RmmResponse
    {
        if (($gate = $this->http->gate($who, $f)) !== null) {
            return $gate;
        }
        [$bodyIn, $bad] = SecurityHttp::body($req);
        if ($bad !== null) {
            return $bad;
        }
        [$stop, $dev] = $this->deviceFor($who, $deviceId, $verb === 'scan' ? SecurityAbility::MANAGE : SecurityAbility::VIEW);
        if ($stop !== null) {
            return $stop;
        }

        return SecurityHttp::guard(function () use ($who, $dev, $verb, $bodyIn): RmmResponse {
            $svc = ($this->clamav)();
            if ($verb === 'status') {
                return self::queued($svc->requestStatus($dev, $who->userId));
            }
            $paths = $bodyIn['paths'] ?? null;
            $paths = is_array($paths) ? implode("\n", array_map('strval', $paths)) : $paths;
            $int = static fn (string $k, int $d): int => isset($bodyIn[$k]) && is_int($bodyIn[$k]) ? $bodyIn[$k] : $d;
            if (!is_string($paths) || (isset($bodyIn['recursive']) && !is_bool($bodyIn['recursive']))) {
                return SecurityHttp::json(422, ['error' => 'paths is a list of absolute paths; recursive is true or false.', 'code' => 'invalid']);
            }
            $scan = ScanRequest::fromLines($paths, (bool) ($bodyIn['recursive'] ?? true), $int('max_findings', \RivetCore\Security\ClamAv\ClamAvProtocol::FINDINGS_DEFAULT), $int('max_minutes', \RivetCore\Security\ClamAv\ClamAvProtocol::MINUTES_DEFAULT));

            return self::queued($svc->requestScan($dev, $scan, $who->userId));
        });
    }

    /** @param list<string> $f */
    private function cancelScan(RmmRequest $req, RmmPrincipal $who, array $f, string $jobId): RmmResponse
    {
        if (($gate = $this->http->gate($who, $f)) !== null) {
            return $gate;
        }
        $row = $this->sql->one('SELECT device_id FROM clamav_job WHERE job_id = ?', [$jobId]);
        [$stop, $dev] = $this->deviceFor($who, $row === null ? 0 : (int) $row['device_id'], SecurityAbility::MANAGE);
        if ($stop !== null || $row === null) {
            return $stop ?? SecurityHttp::notFound();
        }

        return SecurityHttp::guard(function () use ($who, $dev, $jobId): RmmResponse {
            $r = ($this->clamav)()->cancelScan($dev, $who->userId, $jobId);

            return $r['ok'] ? SecurityHttp::json(200, ['cancelled' => true, 'job_id' => $jobId]) : self::refused($r);
        });
    }

    /** @param list<string> $f */
    private function quarantineAction(RmmRequest $req, RmmPrincipal $who, array $f, int $recordId, string $verb): RmmResponse
    {
        [$stop, $client] = $this->http->enter($req, $who, $f, SecurityAbility::MANAGE, null, true);
        if ($stop !== null) {
            return $stop;
        }

        return SecurityHttp::guard(function () use ($who, $client, $recordId, $verb): RmmResponse {
            $rec = ($this->quarantine)()->get($who->userId, $client, $recordId);
            $dev = $rec === null ? null : $this->devices->find($rec->deviceId);
            if ($rec === null || $dev === null || (int) $dev['client_id'] !== $client) {
                return SecurityHttp::notFound();
            }
            $svc = ($this->clamav)();
            $r = match ($verb) {
                'delete' => $svc->requestDelete($dev, $who->userId, $recordId),
                default => $svc->requestRestore($dev, $who->userId, $recordId, $verb === 'false_positive'),
            };

            return self::queued($r);
        });
    }

    // ------------------------------------------------------------------ apps to update

    /** @param list<string> $rest */
    private function appsRoute(RmmRequest $req, RmmPrincipal $who, string $method, array $rest): RmmResponse
    {
        $f = ['wazuh'];
        $shape = $rest === [] ? 'list' : ($rest === ['cves'] ? 'cves' : (count($rest) === 2 && $rest[0] === 'devices' && SecurityHttp::id($rest[1]) !== null ? 'device' : ''));
        if ($shape === '') {
            return $this->afterGate($who, $f, SecurityHttp::notFound());
        }
        if ($method !== 'GET') {
            return $this->afterGate($who, $f, SecurityHttp::methodNotAllowed());
        }
        if (($gate = $this->http->gate($who, $f)) !== null) {
            return $gate;
        }
        $source = $this->apps === null ? null : ($this->apps)();
        if ($source === null) {
            return self::notConfigured();
        }
        /** @var array<string,mixed> $q a query value can be a list (`type[]=a`) */
        $q = $req->query;
        $invalid = SecurityHttp::json(422, ['error' => 'client_id, device_id, severity, fix, sort, dir, limit, offset, q, name, type or version is not valid.', 'code' => 'invalid']);
        foreach (['client_id', 'device_id', 'severity', 'fix', 'sort', 'dir', 'limit', 'offset', 'q', 'name', 'type', 'version'] as $k) {
            if (isset($q[$k]) && (!is_string($q[$k]) || strlen($q[$k]) > 400)) {
                return $invalid;   // a list (type[]=a) or a very long value is not a value
            }
        }
        $num = static fn (string $k): int|false|null => !isset($q[$k]) || $q[$k] === '' ? null : (ctype_digit((string) $q[$k]) && strlen((string) $q[$k]) <= 9 ? (int) $q[$k] : false);
        $client = $num('client_id');
        $limit = $num('limit');
        $offset = $num('offset');
        $device = $num('device_id');
        $sev = (string) ($q['severity'] ?? '');
        $fix = (string) ($q['fix'] ?? '');
        $sort = (string) ($q['sort'] ?? 'severity');
        $dir = (string) ($q['dir'] ?? '');
        if ($client === false || $limit === false || $offset === false || $device === false || ($client !== null && $client <= 0) || ($sev !== '' && !in_array($sev, AppsQuery::SEVERITIES, true))
            || !in_array($fix, ['', 'true', 'false', '1', '0'], true) || !in_array($sort, AppsQuery::SORTS, true) || !in_array($dir, ['', 'asc', 'desc'], true)
            || ($shape !== 'list' && $client === null) || ($shape === 'cves' && ($device === null || !isset($q['name']) || $q['name'] === '' || strlen($q['name']) > 400))) {
            return $invalid;
        }
        $query = new AppsQuery($client, $sev === '' ? null : $sev, $fix === '' ? null : in_array($fix, ['true', '1'], true), (string) ($q['q'] ?? ''), $sort, $dir === '' ? null : $dir === 'desc', $limit ?? 50, $offset ?? 0);
        $visible = $this->http->visibleClients($who);

        return SecurityHttp::guard(function () use ($source, $who, $visible, $shape, $query, $client, $rest, $device, $q): RmmResponse {
            if ($shape === 'list') {
                return SecurityHttp::json(200, $source->byApp($who->userId, $visible, $query));
            }
            if ($shape === 'device') {
                $r = $source->byDevice($who->userId, $visible, (int) $client, (int) $rest[1], $query);

                return $r === null ? SecurityHttp::notFound() : SecurityHttp::json(200, $r);
            }
            $r = $source->cves($who->userId, $visible, (int) $client, (int) $device, (string) $q['name'], $q['type'] ?? '', $q['version'] ?? '');

            return $r === null ? SecurityHttp::notFound() : SecurityHttp::json(200, $r);
        });
    }

    // ------------------------------------------------------------------ Wazuh

    /** @param list<string> $rest */
    private function wazuhRoute(RmmRequest $req, RmmPrincipal $who, string $method, array $rest): RmmResponse
    {
        $f = ['wazuh'];
        if (in_array($rest[0] ?? '', ['suggestions', 'group_mappings', 'hidden_links', 'accept_rebuild'], true)) {
            return $this->wazuhCompany($req, $who, $f, $method, $rest);
        }
        if ($rest === ['sync_now']) {
            return $method === 'POST' ? $this->wazuhSyncNow($req, $who, $f) : $this->afterGate($who, $f, SecurityHttp::methodNotAllowed());
        }
        if (count($rest) === 3 && $rest[0] === 'devices' && $rest[2] === 'link' && SecurityHttp::id($rest[1]) !== null) {
            return $method === 'POST' ? $this->wazuhCompany($req, $who, $f, $method, $rest) : $this->afterGate($who, $f, SecurityHttp::methodNotAllowed());
        }
        if (count($rest) === 3 && $rest[0] === 'devices' && $rest[2] === 'unlink' && SecurityHttp::id($rest[1]) !== null) {
            return $method === 'POST' ? $this->wazuhUnlink($req, $who, $f, (int) $rest[1]) : $this->afterGate($who, $f, SecurityHttp::methodNotAllowed());
        }
        if ($rest === ['agent_overview']) {
            return $method === 'GET' ? $this->wazuhAgentOverview($req, $who, $f) : $this->afterGate($who, $f, SecurityHttp::methodNotAllowed());
        }
        $key = $rest === ['agents'] || $rest === ['groups'] || $rest === ['sync'] ? $rest[0] : (count($rest) === 3 && $rest[0] === 'groups' && $rest[2] === 'assign' ? 'assign' : '');
        if ($key === '') {
            return $this->afterGate($who, $f, SecurityHttp::notFound());
        }
        if ($key === 'groups' && $method === 'POST') {
            return $this->wazuhWrite($req, $who, $f, SecurityAbility::WAZUH_MANAGER_EDIT, 'group');
        }
        $expect = $key === 'sync' || $key === 'assign' ? 'POST' : 'GET';
        if ($method !== $expect) {
            return $this->afterGate($who, $f, SecurityHttp::methodNotAllowed());
        }
        if ($key === 'sync') {
            return $this->wazuhWrite($req, $who, $f, SecurityAbility::MANAGE, 'sync');
        }
        if ($key === 'assign') {
            return $this->wazuhWrite($req, $who, $f, SecurityAbility::WAZUH_MANAGER_EDIT, 'assign', $rest[1]);
        }
        $ability = SecurityAbility::VIEW;
        [$stop, $client] = $this->http->enter($req, $who, $f, $ability);
        if ($stop !== null) {
            return $stop;
        }
        $m = ($this->wazuh)();
        if ($m === null) {
            return self::notConfigured();
        }

        return SecurityHttp::guard(function () use ($m, $who, $client, $key): RmmResponse {
            if ($key === 'groups') {
                return SecurityHttp::json(200, ['items' => array_map(static fn ($g): array => ['name' => $g->name, 'agent_count' => $g->agentCount], $m->groups($who->userId, $client))]);
            }
            $items = [];
            foreach ($m->agents($who->userId, $client) as $row) {
                $a = $row['agent'];
                $items[] = ['id' => $a->id, 'name' => $a->name, 'ip' => $a->ip, 'status' => $a->status, 'version' => $a->version, 'groups' => $a->groups, 'os' => $a->osName,
                    'last_keep_alive' => SecurityHttp::time($a->lastKeepAlive), 'device_id' => $row['device_id']];
            }

            return SecurityHttp::json(200, ['items' => $items]);
        });
    }

    /**
     * GET wazuh/agent_overview: {@see WazuhManagement::agentOverview()}. `client_ids` (comma list) narrows to those clients, otherwise every client the caller may
     * see; `refresh=1` asks the managers live (at most once per connection). Each agent row carries the client it is shown for and its current `groups`.
     *
     * @param list<string> $f
     */
    private function wazuhAgentOverview(RmmRequest $req, RmmPrincipal $who, array $f): RmmResponse
    {
        if (($gate = $this->http->gate($who, $f)) !== null) {
            return $gate;
        }
        $m = ($this->wazuh)();
        if ($m === null) {
            return self::notConfigured();
        }
        $visible = $this->http->visibleClients($who);
        $ask = null;
        if (isset($req->query['client_ids']) && $req->query['client_ids'] !== '') {
            $ask = [];
            foreach (explode(',', (string) $req->query['client_ids']) as $c) {
                if (!ctype_digit(trim($c)) || (int) trim($c) <= 0) {
                    return SecurityHttp::json(422, ['error' => 'client_ids is a comma separated list of client ids.', 'code' => 'invalid']);
                }
                $ask[] = (int) trim($c);
            }
            $ask = array_slice(array_values(array_unique($ask)), 0, 500);
        }
        if ($visible !== null) {
            $ask = $ask === null ? $visible : array_values(array_intersect($ask, $visible));
        } elseif ($ask === null) {
            $ask = array_map(static fn (array $r): int => (int) $r['client_id'], $this->sql->all("SELECT client_id FROM security_integration WHERE provider = 'wazuh' AND client_id > 0 LIMIT 1000"));
            $ask = array_values(array_unique(array_merge($ask, $m->globalScope()?->servedClients() ?? [])));
        }
        $refresh = in_array((string) ($req->query['refresh'] ?? ''), ['1', 'true'], true);

        return SecurityHttp::guard(function () use ($m, $who, $ask, $refresh): RmmResponse {
            $r = $m->agentOverview($who->userId, $ask, $refresh);
            $row = static fn (WazuhAgent $a): array => ['id' => $a->id, 'name' => $a->name, 'ip' => $a->ip, 'status' => $a->status, 'version' => $a->version, 'groups' => $a->groups, 'os' => $a->osName,
                'last_keep_alive' => SecurityHttp::time($a->lastKeepAlive)];
            $group = static fn (WazuhGroup $g): array => ['name' => $g->name, 'agent_count' => $g->agentCount];
            $body = [
                'connections' => array_map(static fn (array $c): array => ['scope' => $c['scope'], 'client_ids' => $c['clients'], 'read_at' => SecurityHttp::time($c['read_at']), 'age_seconds' => $c['age_seconds'],
                    'source' => $c['live'] ? 'live' : ($c['stored'] ? 'stored' : 'none'), 'error' => $c['error'], 'waiting' => $c['waiting'], 'complete' => $c['complete'], 'agents_total' => $c['agents_total'], 'paused_until' => SecurityHttp::time($c['paused_until'])], $r['connections']),
                'items' => array_map(static fn (array $i): array => ['client_id' => $i['client_id']] + $row($i['agent']) + ['device_id' => $i['device_id']], $r['items']),
                'groups' => array_map($group, $r['groups']),
            ];
            if ($r['unlinked'] !== null) {
                $body['unlinked'] = array_map($row, $r['unlinked']);
                $body['all_groups'] = array_map($group, $r['all_groups'] ?? []);
            }

            return SecurityHttp::json(200, $body);
        });
    }

    /**
     * The company-wide decisions: suggestions of the company-wide connection and the group-to-client mapping. They show host names of every client, so they are
     * role-level (client 0) and administrator-only; {@see WazuhManagement} checks.
     *
     *   GET  wazuh/suggestions                      pending name matches (agent, client, device)
     *   POST wazuh/suggestions/{id}/confirm|reject  link, or decline
     *   GET  wazuh/group_mappings                   Wazuh group => client id
     *   PUT  wazuh/group_mappings/{group}           {client_id: int|null}
     *
     * @param list<string> $f
     * @param list<string> $rest
     */
    private function wazuhCompany(RmmRequest $req, RmmPrincipal $who, array $f, string $method, array $rest): RmmResponse
    {
        $what = $rest[0];
        $sub = $rest[2] ?? null;
        $ok = match ($what) {
            'suggestions' => $rest === ['suggestions'] ? $method === 'GET' : (count($rest) === 3 && SecurityHttp::id($rest[1]) !== null && in_array($sub, ['confirm', 'reject'], true) && $method === 'POST'),
            'hidden_links' => $rest === ['hidden_links'] ? $method === 'GET' : (count($rest) === 3 && SecurityHttp::id($rest[1]) !== null && in_array($sub, ['restore', 'discard'], true) && $method === 'POST'),
            'accept_rebuild' => $rest === ['accept_rebuild'] && $method === 'POST',
            'devices' => count($rest) === 3 && $sub === 'link' && SecurityHttp::id($rest[1]) !== null && $method === 'POST',
            default => $rest === ['group_mappings'] ? $method === 'GET' : (count($rest) === 2 && $method === 'PUT'),
        };
        if (!$ok) {
            return $this->afterGate($who, $f, in_array($method, ['GET', 'POST', 'PUT'], true) && (count($rest) <= 3) ? SecurityHttp::notFound() : SecurityHttp::methodNotAllowed());
        }
        if (($gate = $this->http->gate($who, $f)) !== null) {
            return $gate;
        }
        [$in, $bad] = SecurityHttp::body($req);
        if ($bad !== null) {
            return $bad;
        }
        $m = ($this->wazuh)();
        if ($m === null) {
            return self::notConfigured();
        }

        return SecurityHttp::guard(function () use ($m, $who, $rest, $in, $what, $sub, $req): RmmResponse {
            try {
                if ($what === 'hidden_links') {
                    if ($rest === ['hidden_links']) {
                        $only = isset($req->query['client_id']) && SecurityHttp::id((string) $req->query['client_id']) !== null ? (int) $req->query['client_id'] : null;

                        return SecurityHttp::json(200, ['items' => $m->hiddenLinks($who->userId, $only)]);
                    }
                    $c = $in['client_id'] ?? null;
                    if (!is_int($c) || $c <= 0) {
                        return SecurityHttp::json(422, ['error' => 'client_id is a client id.', 'code' => 'invalid']);
                    }
                    $dev = (int) $rest[1];
                    if ($sub === 'restore') {
                        $m->restoreHiddenLink($who->userId, $c, $dev);

                        return SecurityHttp::json(200, ['device_id' => $dev, 'restored' => true]);
                    }
                    $m->discardHiddenLink($who->userId, $c, $dev);

                    return SecurityHttp::json(200, ['device_id' => $dev, 'discarded' => true]);
                }
                if ($what === 'devices') {
                    $c = $in['client_id'] ?? null;
                    $agent = $in['agent_id'] ?? null;
                    if (!is_int($c) || $c <= 0 || !is_string($agent) || $agent === '' || strlen($agent) > 64) {
                        return SecurityHttp::json(422, ['error' => 'client_id is a client id and agent_id the Wazuh agent id.', 'code' => 'invalid']);
                    }
                    $expected = $in['agent_name'] ?? null;
                    if ($expected !== null && (!is_string($expected) || strlen($expected) > 255)) {
                        return SecurityHttp::json(422, ['error' => 'agent_name is the name of the agent the person chose.', 'code' => 'invalid']);
                    }
                    $m->linkDevice($who->userId, $c, (int) $rest[1], $agent, $expected);

                    return SecurityHttp::json(200, ['device_id' => (int) $rest[1], 'agent_id' => $agent, 'linked' => true]);
                }
                if ($what === 'accept_rebuild') {
                    $c = $in['client_id'] ?? 0;
                    if (!is_int($c) || $c < 0) {
                        return SecurityHttp::json(422, ['error' => 'client_id is a client id, or 0 for the company-wide connection.', 'code' => 'invalid']);
                    }
                    $r = $m->acceptRebuild($who->userId, $c);

                    return SecurityHttp::json(200, ['client_id' => $c, 'accepted' => true, 'adopted' => $r['adopted'], 'waiting' => $r['waiting']]);
                }
                if ($what === 'suggestions' && $rest === ['suggestions']) {
                    $state = (string) ($req->query['state'] ?? 'pending');
                    if (!in_array($state, ['pending', 'rejected'], true)) {
                        return SecurityHttp::json(422, ['error' => 'state is pending or rejected.', 'code' => 'invalid']);
                    }

                    $limit = $req->query['limit'] ?? '500';
                    $after = $req->query['after_id'] ?? '0';
                    if (!ctype_digit($limit) || (int) $limit < 1 || !ctype_digit($after)) {
                        return SecurityHttp::json(422, ['error' => 'limit (1 to 500) and after_id are whole numbers.', 'code' => 'invalid']);
                    }
                    $limit = min(500, (int) $limit);
                    $items = $m->suggestions($who->userId, $state, $limit, (int) $after);

                    return SecurityHttp::json(200, ['items' => $items, 'next_after_id' => count($items) === $limit ? $items[array_key_last($items)]['id'] : null]);
                }
                if ($what === 'suggestions') {
                    $id = (int) $rest[1];
                    if ($sub === 'confirm') {
                        $m->confirmSuggestion($who->userId, $id);

                        return SecurityHttp::json(200, ['id' => $id, 'confirmed' => true]);
                    }

                    return $m->rejectSuggestion($who->userId, $id) ? SecurityHttp::json(200, ['id' => $id, 'rejected' => true]) : SecurityHttp::notFound();
                }
                if ($rest === ['group_mappings']) {
                    return SecurityHttp::json(200, ['items' => (object) $m->groupClients($who->userId)]);
                }
                $client = $in['client_id'] ?? null;
                if (!array_key_exists('client_id', $in) || ($client !== null && (!is_int($client) || $client <= 0))) {
                    return SecurityHttp::json(422, ['error' => 'client_id is a client id, or null to remove the mapping.', 'code' => 'invalid']);
                }
                $m->setGroupClient($who->userId, rawurldecode($rest[1]), $client);

                return SecurityHttp::json(200, ['group' => rawurldecode($rest[1]), 'client_id' => $client]);
            } catch (WazuhException $e) {
                if ($e->getCode() === WazuhException::REFUSED) {
                    return SecurityHttp::json(409, ['error' => $e->getMessage(), 'code' => 'conflict']);
                }
                throw $e;
            }
        });
    }

    /**
     * POST wazuh/sync_now: syncs one connection now ({@see \RivetCore\Security\Wazuh\WazuhScheduledSync::syncConnection()}): `client_id` in the body, or `scope=global`
     * for the company-wide connection. Answers `{agents, matched, findings, resolved, reason?}`.
     *
     * @param list<string> $f
     */
    private function wazuhSyncNow(RmmRequest $req, RmmPrincipal $who, array $f): RmmResponse
    {
        [$stop, $client] = $this->begin($req, $who, $f, SecurityAbility::MANAGE, true, 'wazuh');
        if ($stop !== null) {
            return $stop;
        }
        $sync = ($this->wazuhSync ?? static fn () => null)();
        if ($sync === null) {
            return self::notConfigured();
        }

        return SecurityHttp::guard(fn (): RmmResponse => SecurityHttp::json(200, $sync->syncConnection($who->userId, $client)));
    }

    /** @param list<string> $f */
    private function wazuhUnlink(RmmRequest $req, RmmPrincipal $who, array $f, int $deviceId): RmmResponse
    {
        [$stop, $client] = $this->http->enter($req, $who, $f, SecurityAbility::MANAGE, null, true);
        if ($stop !== null) {
            return $stop;
        }
        $m = ($this->wazuh)();
        if ($m === null) {
            return self::notConfigured();
        }

        return SecurityHttp::guard(function () use ($m, $who, $client, $deviceId): RmmResponse {
            if ($this->sql->val('SELECT device_id FROM endpoint_agent_devices WHERE device_id = ? AND client_id = ?', [$deviceId, $client]) === null) {
                return SecurityHttp::notFound();
            }

            return $m->unlinkDevice($who->userId, $client, $deviceId) ? SecurityHttp::json(200, ['device_id' => $deviceId, 'unlinked' => true]) : SecurityHttp::notFound();
        });
    }

    /** @param list<string> $f */
    private function wazuhWrite(RmmRequest $req, RmmPrincipal $who, array $f, string $ability, string $what, ?string $group = null): RmmResponse
    {
        [$stop, $client, $in] = $this->http->enter($req, $who, $f, $ability, null, true);
        if ($stop !== null) {
            return $stop;
        }
        $m = ($this->wazuh)();
        if ($m === null) {
            return self::notConfigured();
        }

        return SecurityHttp::guard(function () use ($m, $who, $client, $in, $what, $group): RmmResponse {
            if ($what === 'sync') {
                $r = $m->syncAgents($who->userId, $client);

                return SecurityHttp::json(200, ['linked' => (object) $r->linked, 'already_linked' => $r->alreadyLinked, 'ambiguous' => (object) $r->ambiguous, 'unmatched' => (object) $r->unmatched]);
            }
            if ($what === 'group') {
                $name = $in['name'] ?? null;
                if (!is_string($name)) {
                    return SecurityHttp::json(422, ['error' => 'name is required.', 'code' => 'invalid']);
                }
                $m->createGroup($who->userId, $client, $name);

                return SecurityHttp::json(201, ['name' => $name]);
            }
            $device = $in['device_id'] ?? null;
            if (!is_int($device) || $device <= 0 || $this->sql->val('SELECT device_id FROM endpoint_agent_devices WHERE device_id = ? AND client_id = ?', [$device, $client]) === null) {
                return SecurityHttp::json(422, ['error' => 'device_id is a device of this client.', 'code' => 'invalid']);
            }
            $m->assignDeviceToGroup($who->userId, $client, $device, (string) $group);

            return SecurityHttp::json(200, ['device_id' => $device, 'group' => $group]);
        });
    }

    // ------------------------------------------------------------------ shapes

    /** @param array{ok:bool,job_id?:string,skipped?:string,error?:string,code?:string} $r */
    private static function queued(array $r): RmmResponse
    {
        if (!$r['ok']) {
            return self::refused($r);
        }

        return SecurityHttp::json(202, ['job_id' => $r['job_id'] ?? null, 'skipped' => $r['skipped'] ?? null]);
    }

    /** @param array{ok:bool,error?:string,code?:string} $r */
    private static function refused(array $r): RmmResponse
    {
        $code = (string) ($r['code'] ?? 'invalid');
        $status = match ($code) {
            'feature_disabled' => 404,
            'invalid' => 422,
            'not_found' => 404,
            default => 409,
        };

        return SecurityHttp::json($status, ['error' => (string) ($r['error'] ?? 'Refused.'), 'code' => $code === 'feature_disabled' ? 'disabled' : $code]);
    }

    private static function notConfigured(): RmmResponse
    {
        return SecurityHttp::json(501, ['error' => 'This server has no secret envelope configured for Security integrations.', 'code' => 'not_configured']);
    }

    /** A field name echoed back in an error: letters, digits, dots and underscores only, cut short. */
    private static function safeName(string $n): string
    {
        return substr((string) preg_replace('/[^A-Za-z0-9_.]/', '', $n), 0, 40);
    }

    /** @return array<string,mixed> */
    /**
     * What `$who` may see of a connection. A company-wide connection that a client uses belongs to the whole company: its addresses, user names, CA and
     * allowed networks are for super admins; anyone else who may view the client gets `scope`, `enabled` and `provider` only.
     *
     * @return array<string,mixed>
     */
    private function shown(SecurityIntegration $i, RmmPrincipal $who, int $client): array
    {
        if ($i->isGlobal() && $client > 0 && ($this->roles === null || $this->roles->roleOf($who->userId, $client) !== 'super_admin')) {
            return ['scope' => 'global', 'provider' => $i->provider, 'enabled' => $i->enabled];
        }

        return self::integration($i);
    }

    /** @return array<string,mixed> */
    private static function integration(SecurityIntegration $i): array
    {
        return ['id' => $i->id, 'client_id' => $i->clientId, 'scope' => $i->isGlobal() ? 'global' : 'client', 'provider' => $i->provider, 'enabled' => $i->enabled, 'settings' => (object) $i->settings, 'secret_names' => $i->secretNames, 'updated_at' => $i->updatedAt, 'version' => $i->version];
    }

    /** @return array<string,mixed> */
    private static function finding(SecurityFinding $f): array
    {
        return ['id' => $f->id, 'client_id' => $f->clientId, 'device_id' => $f->deviceId, 'provider' => $f->provider, 'severity' => $f->severity->value, 'kind' => $f->kind, 'title' => $f->title,
            'ref' => $f->ref, 'status' => $f->status->value, 'first_seen' => SecurityHttp::time($f->firstSeen), 'last_seen' => SecurityHttp::time($f->lastSeen)];
    }

    /** @return array<string,mixed> */
    private static function quarantine(QuarantineRecord $q): array
    {
        return ['id' => $q->id, 'client_id' => $q->clientId, 'device_id' => $q->deviceId, 'original_path' => $q->originalPath, 'sha256' => $q->sha256, 'size_bytes' => $q->sizeBytes, 'threat' => $q->threat,
            'status' => $q->status->value, 'finding_id' => $q->findingId, 'quarantined_at' => SecurityHttp::time($q->quarantinedAt)];
    }
}
