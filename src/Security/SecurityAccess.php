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

    /**
     * The {@see SecuritySystemActor} (the scheduler's housekeeping) is accepted for `security.manage` only, whatever the policy says about a null user; for any
     * other ability it is refused like an unauthorised person.
     */
    public function require(int|SecuritySystemActor|null $actor, string $ability, int $clientId): void
    {
        if ($actor instanceof SecuritySystemActor) {
            if ($ability !== SecurityAbility::MANAGE) {
                throw new AccessDenied($ability, 'client', $clientId);
            }

            return;
        }
        if ($this->policy !== null) {
            AccessDenied::unless($this->policy, $actor, $ability, 'client', $clientId);
        }
    }
}
