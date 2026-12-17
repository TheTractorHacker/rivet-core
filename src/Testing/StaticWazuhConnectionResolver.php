<?php

declare(strict_types=1);

namespace RivetCore\Testing;

use RivetCore\Security\Wazuh\WazuhConnection;
use RivetCore\Security\Wazuh\WazuhConnectionResolver;

/**
 * A {@see WazuhConnectionResolver} that answers from a fixed map of client id to connection (tests, scripts).
 *
 * @api
 */
final class StaticWazuhConnectionResolver implements WazuhConnectionResolver
{
    /** @param array<int,WazuhConnection> $byClient */
    public function __construct(private readonly array $byClient)
    {
    }

    public function resolve(int $clientId): ?WazuhConnection
    {
        return $this->byClient[$clientId] ?? null;
    }
}
