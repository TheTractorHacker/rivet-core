<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

/**
 * One person who wrote the body of a draft or revision, with the role they had when they did. User 0 with the role `unknown` stands for a writer that was
 * not recorded (a draft from before the editor record existed); it always makes a revision wait for approval while the policy is on.
 *
 * @api
 */
final class ConfigEditor
{
    public function __construct(public readonly int $userId, public readonly string $role)
    {
    }

    public function isUnknown(): bool
    {
        return $this->userId === 0;
    }
}
