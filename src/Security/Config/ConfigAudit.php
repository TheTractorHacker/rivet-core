<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

use RivetCore\Security\SecurityAudit;

/**
 * Event types of configuration management, written through {@see SecurityAudit} (the existing audit module). Metadata holds ids, hashes, states and roles,
 * never a profile body or a secret.
 *
 * @api
 */
final class ConfigAudit
{
    public const PROFILE_CREATED = 'security.config.profile_created';
    public const PROFILE_UPDATED = 'security.config.profile_updated';
    public const PROFILE_DELETED = 'security.config.profile_deleted';
    public const REVISION_PUBLISHED = 'security.config.revision_published';
    public const APPROVAL_REQUESTED = 'security.config.approval_requested';
    public const APPROVAL_APPROVED = 'security.config.approval_approved';
    public const APPROVAL_REJECTED = 'security.config.approval_rejected';
    public const APPROVAL_POLICY_CHANGED = 'security.config.approval_policy_changed';
    public const DEPLOYMENT_CREATED = 'security.config.deployment_created';
    public const DEPLOYMENT_STATE_CHANGED = 'security.config.deployment_state_changed';
    public const DEVICE_STATE_CHANGED = 'security.config.device_state_changed';
    public const DRIFT_DETECTED = 'security.config.drift_detected';
    public const DRIFT_RESOLVED = 'security.config.drift_resolved';
    public const ROLLOUT_CREATED = 'security.config.rollout_created';
    public const ROLLOUT_PROMOTED = 'security.config.rollout_promoted';
    public const ROLLOUT_TEST_REMOVED = 'security.config.rollout_test_device_removed';
    public const ROLLOUT_TEST_ADDED = 'security.config.rollout_test_device_added';

    /** @return list<string> */
    public static function all(): array
    {
        return [self::PROFILE_CREATED, self::PROFILE_UPDATED, self::PROFILE_DELETED, self::REVISION_PUBLISHED, self::APPROVAL_REQUESTED, self::APPROVAL_APPROVED,
            self::APPROVAL_REJECTED, self::APPROVAL_POLICY_CHANGED, self::DEPLOYMENT_CREATED, self::DEPLOYMENT_STATE_CHANGED, self::DEVICE_STATE_CHANGED,
            self::DRIFT_DETECTED, self::DRIFT_RESOLVED, self::ROLLOUT_CREATED, self::ROLLOUT_PROMOTED, self::ROLLOUT_TEST_REMOVED, self::ROLLOUT_TEST_ADDED];
    }
}
