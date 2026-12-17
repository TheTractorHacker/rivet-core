<?php

declare(strict_types=1);

namespace RivetCore\Security;

/**
 * What a provider says about itself (for an integration or a device). The message is shown to people: it never holds a secret.
 *
 * @api
 */
final class ProviderHealth
{
    public function __construct(
        public readonly HealthStatus $status,
        public readonly string $message = '',
        public readonly ?\DateTimeImmutable $checkedAt = null,
    ) {
    }

    public static function unknown(string $message = ''): self
    {
        return new self(HealthStatus::Unknown, $message);
    }

    public function isOk(): bool
    {
        return $this->status === HealthStatus::Ok;
    }
}
