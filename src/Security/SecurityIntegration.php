<?php

declare(strict_types=1);

namespace RivetCore\Security;

/**
 * A client's connection to one provider, as read back. It never holds a secret: `secretNames` lists which secret fields are set.
 *
 * @api
 */
final class SecurityIntegration
{
    /**
     * @param array<string,mixed> $settings non-secret settings
     * @param list<string> $secretNames names of the secret fields that have a value
     */
    public function __construct(
        public readonly int $id,
        public readonly int $clientId,
        public readonly string $provider,
        public readonly bool $enabled,
        public readonly array $settings,
        public readonly array $secretNames,
        public readonly string $updatedAt,
    ) {
    }
}
