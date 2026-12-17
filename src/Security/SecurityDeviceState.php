<?php

declare(strict_types=1);

namespace RivetCore\Security;

/**
 * What is known about one provider on one device. Any field a provider cannot know is null.
 *
 * @api
 */
final class SecurityDeviceState
{
    public function __construct(
        public readonly string $provider,
        public readonly int $clientId,
        public readonly int $deviceId,
        public readonly ?string $installedVersion,
        public readonly HealthStatus $serviceHealth,
        public readonly ?\DateTimeImmutable $signaturesUpdatedAt,
        public readonly ?\DateTimeImmutable $rulesUpdatedAt,
        public readonly ?\DateTimeImmutable $lastSeen,
    ) {
    }

    /** Seconds since the signatures were updated, or null when unknown. */
    public function signatureAgeSeconds(\DateTimeImmutable $now): ?int
    {
        return $this->signaturesUpdatedAt === null ? null : max(0, $now->getTimestamp() - $this->signaturesUpdatedAt->getTimestamp());
    }

    /** Seconds since the rules were updated, or null when unknown. */
    public function rulesAgeSeconds(\DateTimeImmutable $now): ?int
    {
        return $this->rulesUpdatedAt === null ? null : max(0, $now->getTimestamp() - $this->rulesUpdatedAt->getTimestamp());
    }
}
