<?php

declare(strict_types=1);

namespace RivetCore\Security;

/**
 * One normalised finding. Providers keep the detail; this is the summary plus a link (`ref`) to the provider's own console, never a copy of its data.
 * `externalId` is the provider's stable id for the finding: the same (client, provider, externalId) is the same finding on every sync.
 *
 * @api
 */
final class SecurityFinding
{
    public function __construct(
        public readonly string $provider,
        public readonly int $clientId,
        public readonly ?int $deviceId,
        public readonly Severity $severity,
        public readonly string $kind,
        public readonly string $title,
        public readonly string $ref,
        public readonly \DateTimeImmutable $firstSeen,
        public readonly \DateTimeImmutable $lastSeen,
        public readonly string $externalId,
        public readonly FindingStatus $status = FindingStatus::Open,
        public readonly ?int $id = null,
    ) {
    }
}
