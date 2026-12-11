<?php

declare(strict_types=1);

namespace RivetCore\Documents;

/**
 * Template identities and their versions, with the life cycle that keeps history trustworthy:
 *
 *   draft --publish--> published --(a newer version is published, or archiveVersion)--> archived
 *   draft --archiveVersion (discard)--> archived
 *
 *  - Only a DRAFT can be edited. A published or archived version's body, metadata and hash never change
 *    ({@see VersionStateException} on any attempt); to change a published template, make a new draft from it.
 *  - At most one draft per template; at most one published version per template (publishing archives the previous one).
 *  - Version numbers per template count up from 1 and are never reused.
 *  - An archived template takes no new draft and no publish; its history stays readable.
 *
 * Every method throws \InvalidArgumentException for bad input (unknown id, bad key, a body that does not parse).
 *
 * @api
 */
interface DocumentTemplateStoreInterface
{
    public const STATE_DRAFT = 'draft';
    public const STATE_PUBLISHED = 'published';
    public const STATE_ARCHIVED = 'archived';
    /** A version shipped in the package, copied in by the seeder (a later phase). */
    public const SOURCE_BUILTIN = 'builtin';
    /** A version written by the organisation. */
    public const SOURCE_CUSTOM = 'custom';

    /** Template keys: lowercase letters, digits, dot, dash, underscore; 1 to 100 characters, starting with a letter or digit. */
    public const KEY_RE = '/^[a-z0-9][a-z0-9._-]{0,99}$/D';

    /**
     * @param int $clientId 0 = the whole organisation; a client id scopes the template to that client
     * @throws \InvalidArgumentException for a bad key, an empty title or a key already used in that scope
     */
    public function createTemplate(string $key, string $title, string $docType = 'document', int $clientId = 0, ?int $actorUserId = null): DocumentTemplate;

    public function template(int $templateId): ?DocumentTemplate;

    public function findTemplate(string $key, int $clientId = 0): ?DocumentTemplate;

    /**
     * @param int|null $clientId null = every scope; otherwise only that scope
     * @return list<DocumentTemplate> ordered by key then client
     */
    public function templates(?int $clientId = null, bool $includeArchived = false): array;

    /** Marks the template archived. Versions are untouched. Archiving twice is a no-op. */
    public function archiveTemplate(int $templateId, ?int $actorUserId = null): DocumentTemplate;

    /**
     * Starts the next version as a draft.
     *
     * @param array<string,mixed> $meta
     * @param int|null $basedOnVersionId the version this one was edited from; null = the template's published version (or none)
     * @param string $source {@see self::SOURCE_CUSTOM} or {@see self::SOURCE_BUILTIN}
     * @throws VersionStateException when the template already has a draft or is archived
     * @throws \InvalidArgumentException when the body does not parse (see {@see Merge}) or the metadata cannot be stored
     */
    public function createDraft(int $templateId, string $body, array $meta = [], ?int $actorUserId = null, string $note = '', ?int $basedOnVersionId = null, string $source = self::SOURCE_CUSTOM): DocumentTemplateVersion;

    /**
     * @param array<string,mixed> $meta
     * @throws VersionStateException unless the version is a draft
     */
    public function updateDraft(int $versionId, string $body, array $meta = [], ?int $actorUserId = null, ?string $note = null): DocumentTemplateVersion;

    /**
     * Draft becomes published; the template's previously published version becomes archived. Audited by implementations that have an audit trail.
     *
     * @throws VersionStateException unless the version is a draft, or the template is archived
     * @throws \InvalidArgumentException when the body does not parse
     */
    public function publish(int $versionId, ?int $actorUserId = null): DocumentTemplateVersion;

    /**
     * Retire a published version or discard a draft. Content is untouched. Archiving an archived version is a no-op.
     */
    public function archiveVersion(int $versionId, ?int $actorUserId = null): DocumentTemplateVersion;

    public function version(int $versionId): ?DocumentTemplateVersion;

    /** @return list<DocumentTemplateVersion> newest (highest number) first */
    public function versions(int $templateId): array;

    public function publishedVersion(int $templateId): ?DocumentTemplateVersion;

    public function draft(int $templateId): ?DocumentTemplateVersion;

    /** True when the stored hash still matches the stored body and metadata; false when it does not or the version is unknown. */
    public function verify(int $versionId): bool;
}
