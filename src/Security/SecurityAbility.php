<?php

declare(strict_types=1);

namespace RivetCore\Security;

/**
 * The abilities the Security module asks an edition's {@see \RivetCore\Contracts\AccessPolicyInterface} about. The subject is `('client', $clientId)`;
 * `$clientId = 0` is the role-level question. A policy that enforces anything must deny an ability it does not know (these are new in this release).
 *
 *  - `security.view`: read integrations (never secrets), findings and device state.
 *  - `security.manage`: create, change and delete a client's integration, change a finding's status.
 *  - `config.edit`: edit configuration profiles (drafts).
 *  - `config.approve`: approve a published revision (who needs approval is configurable, not decided here).
 *  - `config.deploy`: deploy an approved revision to devices.
 *  - `wazuh.manager.edit`: change Wazuh manager-level settings (separate from device configuration).
 *
 * @api
 */
final class SecurityAbility
{
    public const VIEW = 'security.view';
    public const MANAGE = 'security.manage';
    public const CONFIG_EDIT = 'config.edit';
    public const CONFIG_APPROVE = 'config.approve';
    public const CONFIG_DEPLOY = 'config.deploy';
    public const WAZUH_MANAGER_EDIT = 'wazuh.manager.edit';

    /** @return list<string> */
    public static function all(): array
    {
        return [self::VIEW, self::MANAGE, self::CONFIG_EDIT, self::CONFIG_APPROVE, self::CONFIG_DEPLOY, self::WAZUH_MANAGER_EDIT];
    }

    /** The safe reason shown when an ability is denied. */
    public static function denial(string $ability): string
    {
        return match ($ability) {
            self::VIEW => 'Your role cannot view security data.',
            self::MANAGE => 'Your role cannot manage security integrations.',
            self::CONFIG_EDIT => 'Your role cannot edit configuration profiles.',
            self::CONFIG_APPROVE => 'Your role cannot approve configuration changes.',
            self::CONFIG_DEPLOY => 'Your role cannot deploy configuration.',
            self::WAZUH_MANAGER_EDIT => 'Your role cannot change Wazuh manager settings.',
            default => 'Your role cannot do that.',
        };
    }
}
