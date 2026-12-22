<?php

declare(strict_types=1);

namespace RivetCore\Security;

/**
 * A {@see SharedHealthProvider} whose `health()` for a client that uses a company-wide connection says only what that client may see (the status and a general
 * sentence: no fleet totals, no server version, no names of other clients' groups), and which can still give the full answer for the connection itself.
 * {@see SecurityHealthMonitor} stores the general answer for each served client and the full one for the company-wide connection (client id 0); the administrator's
 * connection test shows the full one.
 *
 * @api
 */
interface DetailedSharedHealthProvider extends SharedHealthProvider
{
    /** The full health of the connection that `$clientId` is served by (the same as {@see SecurityProvider::health()} for a client with a connection of its own). */
    public function sharedHealth(int $clientId): ProviderHealth;

    /** What a client that uses the shared connection may see of the full answer: its status and a general sentence. */
    public function clientView(ProviderHealth $full): ProviderHealth;
}
