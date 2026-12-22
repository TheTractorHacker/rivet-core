<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv;

/**
 * What the ClamAV provider keeps about one finding beyond its row: the hash the agent read after the scan, the mark "unverified", and the outcome of the last
 * quarantine or restore that did not go through (`outcome` is one of the {@see FindingOutcome} constants, `''` when there is none; `reason` is the agent's closed
 * code or the job state, `[a-z0-9_]` only). {@see FindingOutcome::describe()} turns an outcome into a sentence an edition can show.
 *
 * @api
 */
final class FindingDetail
{
    public function __construct(
        public readonly int $clientId,
        public readonly int $findingId,
        public readonly string $sha256,
        public readonly bool $unverified,
        public readonly string $outcome,
        public readonly string $reason,
        public readonly ?int $linksRemaining,
        public readonly ?string $outcomeJobId,
        public readonly ?\DateTimeImmutable $outcomeAt,
        /** The exact path, kept only when the finding's title shows it redacted (it can hold a secret: show it only to people who may see findings); '' otherwise. Untrusted text. */
        public readonly string $path = '',
        /** True only when the agent proved the detection with a separate scan of exactly that file (the record behind the mark "confirmed"). */
        public readonly bool $verified = false,
    ) {
    }
}
