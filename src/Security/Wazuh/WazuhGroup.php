<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/** @api */
final class WazuhGroup
{
    public function __construct(public readonly string $name, public readonly int $agentCount)
    {
    }
}
