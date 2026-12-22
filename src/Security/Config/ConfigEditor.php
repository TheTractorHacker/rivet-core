<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

/**
 * One person who wrote the body of a draft or revision, with the role they had when they did. User 0 with the role `unknown` stands for a writer that was
 * not recorded (a draft from before the editor record existed); it always makes a revision wait for approval while the policy is on. A writer recorded with the role `unknown` (a draft from before the upgrade) counts the same: publishing never counts as the approval while any writer's role is unknown.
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
        return $this->userId === 0 || $this->role === 'unknown';
    }
}
