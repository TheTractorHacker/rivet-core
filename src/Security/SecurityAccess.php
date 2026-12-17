<?php

declare(strict_types=1);

namespace RivetCore\Security;

use RivetCore\Contracts\AccessDenied;
use RivetCore\Contracts\AccessPolicyInterface;

/**
 * The one place the Security stores ask the edition's policy. Without a policy (a test, a script) nothing is checked; with one, every call needs the ability
 * on `('client', $clientId)` and a user. The stores' read and write paths all go through here.
 *
 * @internal
 */
final class SecurityAccess
{
    public function __construct(private readonly ?AccessPolicyInterface $policy = null)
    {
    }

    public function require(?int $userId, string $ability, int $clientId): void
    {
        if ($this->policy !== null) {
            AccessDenied::unless($this->policy, $userId, $ability, 'client', $clientId);
        }
    }
}
