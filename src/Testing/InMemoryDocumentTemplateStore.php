<?php

declare(strict_types=1);

namespace RivetCore\Testing;

use RivetCore\Contracts\ClockInterface;
use RivetCore\Documents\DocumentContentHash;
use RivetCore\Documents\DocumentTemplate;
use RivetCore\Documents\DocumentTemplateStoreInterface;
use RivetCore\Documents\DocumentTemplateVersion;
use RivetCore\Documents\TemplateRules;
use RivetCore\Documents\VersionStateException;

/**
 * A {@see DocumentTemplateStoreInterface} in memory, for an edition's own tests. It keeps the same life-cycle rules as
 * {@see \RivetCore\Documents\DbDocumentTemplateStore}; it has no audit trail and no locking.
 *
 * @api
 */
final class InMemoryDocumentTemplateStore implements DocumentTemplateStoreInterface
{
    /** @var array<int,array<string,mixed>> */
    private array $templates = [];
    /** @var array<int,array<string,mixed>> */
    private array $versions = [];
    private int $nextTemplate = 1;
    private int $nextVersion = 1;

    public function __construct(private ?ClockInterface $clock = null)
    {
    }

    public function createTemplate(string $key, string $title, string $docType = 'document', int $clientId = 0, ?int $actorUserId = null): DocumentTemplate
    {
        $key = TemplateRules::key($key);
        $title = TemplateRules::title($title);
        $docType = TemplateRules::docType($docType);
        if ($clientId < 0) {
            throw new \InvalidArgumentException('The client id cannot be negative (0 = the whole organisation).');
        }
        if ($this->findTemplate($key, $clientId) !== null) {
            throw new \InvalidArgumentException('A template with the key "' . $key . '" already exists in that scope.');
        }
        $id = $this->nextTemplate++;
        $this->templates[$id] = ['id' => $id, 'key' => $key, 'client' => $clientId, 'type' => $docType, 'title' => $title, 'by' => $actorUserId, 'at' => $this->now(), 'archived' => null];

        return $this->t($id);
    }

    public function template(int $templateId): ?DocumentTemplate
    {
        return isset($this->templates[$templateId]) ? $this->t($templateId) : null;
    }

    public function findTemplate(string $key, int $clientId = 0): ?DocumentTemplate
    {
        foreach ($this->templates as $id => $r) {
            if ($r['key'] === $key && $r['client'] === $clientId) {
                return $this->t($id);
            }
        }

        return null;
    }

    public function templates(?int $clientId = null, bool $includeArchived = false): array
    {
        $rows = array_filter($this->templates, static fn (array $r): bool => ($clientId === null || $r['client'] === $clientId) && ($includeArchived || $r['archived'] === null));
        usort($rows, static fn (array $a, array $b): int => [$a['key'], $a['client']] <=> [$b['key'], $b['client']]);

        return array_map(fn (array $r): DocumentTemplate => $this->t($r['id']), $rows);
    }

    public function archiveTemplate(int $templateId, ?int $actorUserId = null): DocumentTemplate
    {
        $this->mustTemplate($templateId);
        $this->templates[$templateId]['archived'] ??= $this->now();

        return $this->t($templateId);
    }

    public function createDraft(int $templateId, string $body, array $meta = [], ?int $actorUserId = null, string $note = '', ?int $basedOnVersionId = null, string $source = self::SOURCE_CUSTOM): DocumentTemplateVersion
    {
        TemplateRules::body($body);
        $metaJson = TemplateRules::meta($meta);
        $source = TemplateRules::source($source);
        $t = $this->mustTemplate($templateId);
        if ($t->isArchived()) {
            throw new VersionStateException('Template "' . $t->key . '" is archived; it takes no new version.');
        }
        if ($this->draft($templateId) !== null) {
            throw new VersionStateException('Template "' . $t->key . '" already has a draft; edit or discard it first.');
        }
        if ($basedOnVersionId === null) {
            $basedOnVersionId = $this->publishedVersion($templateId)?->id;
        } elseif (!isset($this->versions[$basedOnVersionId])) {
            throw new \InvalidArgumentException('The version this draft is based on does not exist.');
        }
        $next = 1;
        foreach ($this->versions as $r) {
            if ($r['template'] === $templateId) {
                $next = max($next, $r['no'] + 1);
            }
        }
        $id = $this->nextVersion++;
        $now = $this->now();
        $this->versions[$id] = [
            'id' => $id, 'template' => $templateId, 'no' => $next, 'state' => self::STATE_DRAFT, 'source' => $source, 'body' => $body, 'meta' => $metaJson,
            'hash' => DocumentContentHash::compute($body, $meta), 'based' => $basedOnVersionId, 'note' => TemplateRules::note($note), 'author' => $actorUserId,
            'created' => $now, 'published' => null, 'publishedBy' => null, 'archived' => null,
        ];

        return $this->v($id);
    }

    public function updateDraft(int $versionId, string $body, array $meta = [], ?int $actorUserId = null, ?string $note = null): DocumentTemplateVersion
    {
        TemplateRules::body($body);
        $metaJson = TemplateRules::meta($meta);
        $v = $this->mustVersion($versionId);
        if (!$v->isDraft()) {
            throw new VersionStateException('Version ' . $v->versionNo . ' is ' . $v->state . ' and cannot be edited; start a new draft instead.');
        }
        $r = &$this->versions[$versionId];
        $r['body'] = $body;
        $r['meta'] = $metaJson;
        $r['hash'] = DocumentContentHash::compute($body, $meta);
        if ($note !== null) {
            $r['note'] = TemplateRules::note($note);
        }
        if ($actorUserId !== null) {
            $r['author'] = $actorUserId;
        }

        return $this->v($versionId);
    }

    public function publish(int $versionId, ?int $actorUserId = null): DocumentTemplateVersion
    {
        $v = $this->mustVersion($versionId);
        $t = $this->mustTemplate($v->templateId);
        if (!$v->isDraft()) {
            throw new VersionStateException('Version ' . $v->versionNo . ' of "' . $t->key . '" is ' . $v->state . '; only a draft can be published.');
        }
        if ($t->isArchived()) {
            throw new VersionStateException('Template "' . $t->key . '" is archived; it cannot publish a version.');
        }
        if (!hash_equals($v->contentHash, DocumentContentHash::compute($v->body, $v->meta))) {
            throw new VersionStateException('The stored hash of this draft does not match its content; it was changed outside the application and is not published.');
        }
        TemplateRules::body($v->body);
        $now = $this->now();
        foreach ($this->versions as $id => $r) {
            if ($r['template'] === $v->templateId && $r['state'] === self::STATE_PUBLISHED) {
                $this->versions[$id]['state'] = self::STATE_ARCHIVED;
                $this->versions[$id]['archived'] = $now;
            }
        }
        $this->versions[$versionId]['state'] = self::STATE_PUBLISHED;
        $this->versions[$versionId]['published'] = $now;
        $this->versions[$versionId]['publishedBy'] = $actorUserId;

        return $this->v($versionId);
    }

    public function archiveVersion(int $versionId, ?int $actorUserId = null): DocumentTemplateVersion
    {
        $v = $this->mustVersion($versionId);
        if ($v->state !== self::STATE_ARCHIVED) {
            $this->versions[$versionId]['state'] = self::STATE_ARCHIVED;
            $this->versions[$versionId]['archived'] = $this->now();
        }

        return $this->v($versionId);
    }

    public function version(int $versionId): ?DocumentTemplateVersion
    {
        return isset($this->versions[$versionId]) ? $this->v($versionId) : null;
    }

    public function versions(int $templateId): array
    {
        $rows = array_filter($this->versions, static fn (array $r): bool => $r['template'] === $templateId);
        usort($rows, static fn (array $a, array $b): int => $b['no'] <=> $a['no']);

        return array_map(fn (array $r): DocumentTemplateVersion => $this->v($r['id']), $rows);
    }

    public function publishedVersion(int $templateId): ?DocumentTemplateVersion
    {
        foreach ($this->versions($templateId) as $v) {
            if ($v->isPublished()) {
                return $v;
            }
        }

        return null;
    }

    public function draft(int $templateId): ?DocumentTemplateVersion
    {
        foreach ($this->versions($templateId) as $v) {
            if ($v->isDraft()) {
                return $v;
            }
        }

        return null;
    }

    public function verify(int $versionId): bool
    {
        $v = $this->version($versionId);

        return $v !== null && hash_equals($v->contentHash, DocumentContentHash::compute($v->body, $v->meta));
    }

    /** Test hook: change stored content behind the store's back, to prove {@see self::verify()} notices. */
    public function tamper(int $versionId, string $body): void
    {
        $this->versions[$versionId]['body'] = $body;
    }

    private function now(): string
    {
        return ($this->clock?->now() ?? new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s');
    }

    private function mustTemplate(int $id): DocumentTemplate
    {
        return $this->template($id) ?? throw new \InvalidArgumentException('Unknown template ' . $id . '.');
    }

    private function mustVersion(int $id): DocumentTemplateVersion
    {
        return $this->version($id) ?? throw new \InvalidArgumentException('Unknown template version ' . $id . '.');
    }

    private function t(int $id): DocumentTemplate
    {
        $r = $this->templates[$id];

        return new DocumentTemplate($r['id'], $r['key'], $r['client'], $r['type'], $r['title'], $r['by'], $r['at'], $r['archived']);
    }

    private function v(int $id): DocumentTemplateVersion
    {
        $r = $this->versions[$id];
        $meta = json_decode($r['meta'], true);

        return new DocumentTemplateVersion($r['id'], $r['template'], $r['no'], $r['state'], $r['source'], $r['body'], is_array($meta) ? $meta : [], $r['hash'], $r['based'], $r['note'], $r['author'], $r['created'], $r['published'], $r['publishedBy'], $r['archived']);
    }
}
