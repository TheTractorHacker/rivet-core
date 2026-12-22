<?php

declare(strict_types=1);

namespace RivetCore\Security;

/**
 * A refusal of a provider-connection change that an edition can show as it is: `$reason` is a stable token ({@see ADMIN_REQUIRED}, {@see SECRETS_REQUIRED}) and
 * the message is a plain sentence without any address or credential. The REST layer answers 403 `admin_required` and 422 `secrets_required`.
 *
 * @api
 */
final class SecurityIntegrationException extends \RuntimeException
{
    /** Only an administrator (the `super_admin` role of the {@see SecurityRoleResolver}) may create, change, delete or test a provider connection. */
    public const ADMIN_REQUIRED = 'admin_required';

    /** The manager, indexer or CA address changed, so the stored secrets were removed: they must be entered again. */
    public const SECRETS_REQUIRED = 'secrets_required';

    /** Someone else saved this connection after it was read: nothing was written. */
    public const CONFLICT = 'conflict';

    public function __construct(public readonly string $reason, string $message)
    {
        parent::__construct($message);
    }

    public static function adminRequired(): self
    {
        return new self(self::ADMIN_REQUIRED, 'Only an administrator can create, change, delete or test a provider connection.');
    }

    public static function secretsRequired(): self
    {
        return new self(self::SECRETS_REQUIRED, 'The address of the connection changed, so its stored passwords were removed. Enter the passwords again.');
    }

    public static function conflict(): self
    {
        return new self(self::CONFLICT, 'This connection was changed by someone else while you were editing it. Reload it and try again.');
    }
}
