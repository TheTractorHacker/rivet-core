<?php

declare(strict_types=1);

namespace RivetCore\Security;

/**
 * A connection to one provider, as read back: a client's own, or the company-wide one (`clientId` 0, see {@see SecurityIntegrationStore::GLOBAL_CLIENT_ID}).
 * It never holds a secret: `secretNames` lists which secret fields are set.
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
        /** Counts the saves of this row (migration 0075): a save that passes the version it read is refused when someone saved in between. */
        public readonly ?int $version = null,
    ) {
    }

    /** True for the company-wide connection that serves every client without a row of its own. */
    public function isGlobal(): bool
    {
        return $this->clientId === SecurityIntegrationStore::GLOBAL_CLIENT_ID;
    }
}
