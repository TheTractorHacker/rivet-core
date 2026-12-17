<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

/**
 * One published, immutable version of a profile. `contentHash` is the SHA-256 of provider, schema version, format and body ({@see hashOf()}); the agent
 * verifies it and reports the hash of what it actually runs, which is how drift is found.
 *
 * @api
 */
final class ConfigRevision
{
    public function __construct(
        public readonly int $id,
        public readonly int $clientId,
        public readonly int $profileId,
        public readonly int $number,
        public readonly string $provider,
        public readonly int $schemaVersion,
        public readonly ConfigFormat $format,
        public readonly string $layer,
        public readonly string $layerRef,
        public readonly string $body,
        public readonly string $contentHash,
        public readonly int $createdBy,
        public readonly string $createdByRole,
        public readonly string $createdAt,
        /** True when {@see ConfigProfileStore::publish()} found the body identical to the latest revision and returned that one instead of creating a new number. */
        public readonly bool $unchanged = false,
    ) {
    }

    public function asUnchanged(): self
    {
        return new self($this->id, $this->clientId, $this->profileId, $this->number, $this->provider, $this->schemaVersion, $this->format, $this->layer, $this->layerRef, $this->body, $this->contentHash, $this->createdBy, $this->createdByRole, $this->createdAt, true);
    }

    public static function hashOf(string $provider, int $schemaVersion, ConfigFormat $format, string $body): string
    {
        return hash('sha256', $provider . "\n" . $schemaVersion . "\n" . $format->value . "\n" . $body);
    }

    /** True when the stored hash still matches the content (a tamper check on a row read back). */
    public function intact(): bool
    {
        return hash_equals($this->contentHash, self::hashOf($this->provider, $this->schemaVersion, $this->format, $this->body));
    }
}
