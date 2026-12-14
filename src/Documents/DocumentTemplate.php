<?php

declare(strict_types=1);

namespace RivetCore\Documents;

/**
 * A template identity. Its words live in {@see DocumentTemplateVersion}s.
 *
 * @api
 */
final readonly class DocumentTemplate
{
    public function __construct(
        public int $id,
        public string $key,
        public int $clientId,
        public string $docType,
        public string $title,
        public ?int $createdBy,
        public string $createdAt,
        public ?string $archivedAt,
    ) {
    }

    public function isArchived(): bool
    {
        return $this->archivedAt !== null;
    }
}
