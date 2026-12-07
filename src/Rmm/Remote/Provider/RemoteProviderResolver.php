<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Remote\Provider;

use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Mesh\MeshService;

/**
 * Picks the remote access provider for a client, and fails closed.
 *
 *  - No stored choice (or a choice that cannot be read) means `mesh`, the behaviour before providers existed. `mesh` is never gated by the `remote_providers` switch.
 *  - A stored id that no registered provider has: refused (`provider_unavailable`), audited, nothing launched. It never falls back to Mesh.
 *  - A registered provider other than `mesh` while the `remote_providers` switch is off (the default): the same refusal, audited.
 *
 * The refusal is a {@see RemoteProviderUnavailable}; the audit row ('Remote Provider Denied') is written here, once, before it is thrown.
 *
 * @api
 */
final class RemoteProviderResolver
{
    public const DEFAULT_PROVIDER = 'mesh';
    public const FEATURE = \RivetCore\Rmm\Remote\RemoteProtocol::FEATURE_REMOTE_PROVIDERS;

    /**
     * @param \Closure(int):?string|null $lookup the client's stored provider id, or null for none (null closure: always the default)
     * @param \Closure():bool|null $nonMeshEnabled whether providers other than `mesh` may be used (null closure: never)
     */
    public function __construct(
        private readonly RemoteProviderRegistry $registry,
        private readonly ?\Closure $lookup = null,
        private readonly ?\Closure $nonMeshEnabled = null,
        private readonly ?RmmAuditInterface $audit = null,
    ) {
    }

    /** A resolver that only knows Mesh and has no stored choice: exactly the behaviour before providers existed. */
    public static function meshOnly(MeshService $mesh): self
    {
        $registry = new RemoteProviderRegistry();
        $registry->register(new MeshRemoteProvider($mesh));

        return new self($registry);
    }

    public function registry(): RemoteProviderRegistry
    {
        return $this->registry;
    }

    /** The provider id configured for a client (the default when none is stored or it cannot be read). */
    public function configuredId(int $clientId): string
    {
        if ($this->lookup === null || $clientId <= 0) {
            return self::DEFAULT_PROVIDER;
        }
        try {
            $id = ($this->lookup)($clientId);
        } catch (\Throwable $e) {
            // Only a missing table (migration 0058 not applied yet) means "the old behaviour". Any other failure must not
            // silently send a client that is stored as another provider to Mesh: refuse, and the caller audits it.
            if (preg_match("/(doesn't exist|no such table|\\b1146\\b|42S02)/i", $e->getMessage() . ' ' . (string) $e->getCode()) === 1) {
                return self::DEFAULT_PROVIDER;
            }
            throw new RemoteProviderUnavailable('unreadable', 'The remote access provider setting for this client could not be read. Try again, or ask an administrator.');
        }

        return is_string($id) && $id !== '' ? $id : self::DEFAULT_PROVIDER;
    }

    /**
     * @throws RemoteProviderUnavailable
     */
    public function resolve(int $clientId, int $assetId = 0, string $action = 'remote session'): RemoteAccessProvider
    {
        try {
            $id = $this->configuredId($clientId);
        } catch (RemoteProviderUnavailable $e) {
            $this->refuse($clientId, $assetId, $action, 'unreadable', 'the provider setting could not be read');
            throw $e;
        }
        $provider = $this->registry->get($id);
        if ($provider === null) {
            $this->refuse($clientId, $assetId, $action, $id, 'unknown provider');
            throw new RemoteProviderUnavailable($id, 'The remote access provider configured for this client is not available. An administrator has to choose another one.');
        }
        if ($id !== self::DEFAULT_PROVIDER && !$this->nonMeshAllowed()) {
            $this->refuse($clientId, $assetId, $action, $id, 'the remote_providers switch is off');
            throw new RemoteProviderUnavailable($id, 'The remote access provider configured for this client is switched off. An administrator has to turn it on or choose another one.');
        }

        return $provider;
    }

    private function nonMeshAllowed(): bool
    {
        if ($this->nonMeshEnabled === null) {
            return false;
        }
        try {
            return ($this->nonMeshEnabled)() === true;
        } catch (\Throwable) {
            return false;
        }
    }

    private function refuse(int $clientId, int $assetId, string $action, string $id, string $why): void
    {
        $this->audit?->record('Remote Provider Denied', "The $action on client $clientId was refused: remote access provider '" . preg_replace('/[^a-z0-9_]/', '?', substr($id, 0, 40)) . "' is not usable ($why)", $clientId, $assetId);
    }
}
