<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Remote\Provider;

/**
 * The configured remote access provider cannot be used (unknown id, or a non-Mesh provider while the `remote_providers` switch is off). Callers fail closed with this
 * message and code; the {@see RemoteProviderResolver} has already written the audit row.
 *
 * @api
 */
final class RemoteProviderUnavailable extends \RuntimeException
{
    public const CODE = 'provider_unavailable';

    public function __construct(public readonly string $providerId, string $message)
    {
        parent::__construct($message);
    }
}
