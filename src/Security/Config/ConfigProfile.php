<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

/**
 * An editable configuration profile of one provider at one layer of one client. A profile is a draft until it is validated; publishing it makes an immutable {@see ConfigRevision}.
 *
 * @api
 */
final class ConfigProfile
{
    public function __construct(
        public readonly int $id,
        public readonly int $clientId,
        public readonly string $provider,
        public readonly string $name,
        public readonly int $schemaVersion,
        public readonly ConfigFormat $format,
        public readonly string $layer,
        public readonly string $layerRef,
        public readonly string $body,
        /** `draft` or `validated` */
        public readonly string $status,
        public readonly ?int $updatedBy,
        public readonly string $updatedAt,
    ) {
    }

    /**
     * The hash of this draft body as {@see ConfigProfileStore::publish()} will publish it ({@see ConfigRevision::hashOf()}). A person reviews a draft, the
     * edition shows or keeps this hash, and publish refuses when the body is no longer the one it names.
     */
    public function contentHash(): string
    {
        return ConfigRevision::hashOf($this->provider, $this->schemaVersion, $this->format, $this->body);
    }
}
