<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

/**
 * The person doing something: the user id and the role the edition resolved for them (`super_admin`, `manager`, `technician`, or an edition role).
 * Core does not know who holds a role; the edition tells it, and the abilities are still asked of the access policy.
 *
 * @api
 */
final class ConfigActor
{
    public function __construct(public readonly int $userId, public readonly string $role)
    {
        if ($userId <= 0 || preg_match(ApprovalPolicy::ROLE_RE, $role) !== 1) {
            throw new \InvalidArgumentException('An actor needs a user id and a role token.');
        }
    }
}
