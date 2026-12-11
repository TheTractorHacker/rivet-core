<?php

declare(strict_types=1);

namespace RivetCore\Documents;

/**
 * One version of a template. Content (`body`, `meta`, `contentHash`) of a published or archived version never changes.
 *
 * @api
 */
final readonly class DocumentTemplateVersion
{
    /**
     * @param array<string,mixed> $meta e.g. ['required_fields' => ['client.name', 'project.name']]
     */
    public function __construct(
        public int $id,
        public int $templateId,
        public int $versionNo,
        public string $state,
        public string $source,
        public string $body,
        public array $meta,
        public string $contentHash,
        public ?int $basedOnVersionId,
        public ?string $changeNote,
        public ?int $authorUserId,
        public string $createdAt,
        public ?string $publishedAt,
        public ?int $publishedBy,
        public ?string $archivedAt,
    ) {
    }

    public function isDraft(): bool
    {
        return $this->state === DocumentTemplateStoreInterface::STATE_DRAFT;
    }

    public function isPublished(): bool
    {
        return $this->state === DocumentTemplateStoreInterface::STATE_PUBLISHED;
    }
}
