<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Remote\Provider;

use RivetCore\Rmm\Support\Sql;

/**
 * The per-client remote access provider in the Core table of migration 0058 (`rmm_client_remote_provider`). No row means the default, `mesh`. Reads never create anything.
 *
 * @api
 */
final class DbRemoteProviderStore
{
    public function __construct(private readonly Sql $sql)
    {
    }

    /** The stored provider id of a client, or null when none is stored. A stored value is returned as it is, valid or not: the resolver refuses an unknown one. */
    public function clientProvider(int $clientId): ?string
    {
        $p = $this->sql->val('SELECT provider FROM rmm_client_remote_provider WHERE client_id = ?', [$clientId]);

        return is_string($p) ? $p : null;
    }

    /** Store (or, with null, remove) the client's provider. False when the client or the id is not acceptable. */
    public function setClientProvider(int $clientId, ?string $provider, int $userId): bool
    {
        if ($clientId <= 0 || ($provider !== null && (preg_match(RemoteProviderRegistry::TOKEN_RE, $provider) !== 1 || in_array($provider, RemoteProviderRegistry::RESERVED, true)))) {
            return false;
        }
        if ($provider === null) {
            $this->sql->run('DELETE FROM rmm_client_remote_provider WHERE client_id = ?', [$clientId]);

            return true;
        }
        $this->sql->run('INSERT INTO rmm_client_remote_provider (client_id, provider, updated_by, updated_at) VALUES (?, ?, ?, ?) '
            . 'ON DUPLICATE KEY UPDATE provider = VALUES(provider), updated_by = VALUES(updated_by), updated_at = VALUES(updated_at)', [$clientId, $provider, $userId, $this->sql->utcNow()]);

        return true;
    }
}
