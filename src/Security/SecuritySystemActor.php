<?php

declare(strict_types=1);

namespace RivetCore\Security;

/**
 * The Security module's own housekeeping, as an actor: the scheduled Wazuh sync resolving findings the manager no longer reports and linking agents, and nothing
 * else. It is neither `null` (which the edition's policy would have to decide on) nor a user id (nobody holds it), and it is only ever a PHP object that the
 * server's own scheduler builds: no request field, header, token or stored value can turn into one (there is no constructor, no factory from input, no
 * unserialization). {@see SecurityAccess} accepts it for {@see SecurityAbility::MANAGE} alone and refuses it for everything else, and only the store methods whose
 * signature names this type can be handed it; the HTTP layer (`src/Rmm/Http`) never mentions it, which a test enforces. Its writes are audited without a user.
 *
 * @internal
 */
final class SecuritySystemActor
{
    private static ?self $instance = null;

    private function __construct()
    {
    }

    public static function instance(): self
    {
        return self::$instance ??= new self();
    }

    private function __clone()
    {
    }

    /** @return array<mixed> */
    public function __serialize(): array
    {
        throw new \LogicException('The system actor is not serialisable.');
    }

    /** @param array<mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('The system actor cannot be created from data.');
    }
}
