<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/**
 * A Wazuh call failed (unreachable, TLS refused, bad credentials, unexpected answer). The message is safe to show: it never holds a URL with
 * credentials, a token or a password.
 *
 * @api
 */
final class WazuhException extends \RuntimeException
{
    public const UNREACHABLE = 1;
    public const TLS = 2;
    public const AUTH = 3;
    public const REFUSED = 4;
    public const PROTOCOL = 5;
}
