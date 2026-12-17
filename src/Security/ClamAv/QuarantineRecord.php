<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv;

/**
 * Metadata of one quarantined file. The file stays on the device (in the agent's root-only quarantine directory); Core keeps only this record.
 *
 * @api
 */
final class QuarantineRecord
{
    public function __construct(
        public readonly int $id,
        public readonly int $clientId,
        public readonly int $deviceId,
        public readonly string $itemId,
        public readonly string $originalPath,
        public readonly string $sha256,
        public readonly int $sizeBytes,
        public readonly string $threat,
        public readonly QuarantineStatus $status,
        public readonly ?int $findingId,
        public readonly \DateTimeImmutable $quarantinedAt,
    ) {
    }
}
