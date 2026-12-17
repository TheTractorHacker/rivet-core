<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/**
 * Finds the client's Wazuh connection (null when the client has none, it is disabled or incomplete). {@see StoreWazuhConnectionResolver} reads the
 * sealed integration store; an edition with its own settings implements this instead.
 *
 * @api
 */
interface WazuhConnectionResolver
{
    public function resolve(int $clientId): ?WazuhConnection;
}
