<?php

declare(strict_types=1);

namespace RivetCore\Documents;

use RivetCore\Audit\AuditService;
use RivetCore\Contracts\ClockInterface;
use RivetCore\Database\DatabaseInterface;
use RivetCore\Database\TransactionGuard;

/**
 * {@see DocumentTemplateStoreInterface} on the Core tables `doc_templates` and `doc_template_versions` (migration 0062).
 *
 * Immutability is enforced here, not trusted to callers: the only UPDATE that touches `body`, `meta_json` or `content_hash` has
 * `AND state = 'draft'` in its WHERE clause and its row count is checked, so a version that was published a moment ago by someone
 * else cannot be rewritten either. Template-level changes (new draft, publish) take the template's row lock first, so two
 * administrators cannot both publish or both open a draft.
 *
 * Publishing and archiving a template write an audit row (`document.template_published`, `document.template_archived`) INSIDE the
 * same transaction: if the audit row cannot be written the change is rolled back. Metadata carries ids, key, version numbers and
 * the content hash; never the body.
 *
 * @api
 */
final class DbDocumentTemplateStore implements DocumentTemplateStoreInterface
{
    public const EVENT_PUBLISHED = 'document.template_published';
    public const EVENT_ARCHIVED = 'document.template_archived';

    public function __construct(
        private DatabaseInterface $database,
        private ClockInterface $clock,
        private ?AuditService $audit = null,
    ) {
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
        try {
            $r = $this->database->execute(
                'INSERT INTO doc_templates (template_key, client_id, doc_type, title, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)',
                [$key, $clientId, $docType, $title, $actorUserId, $this->now()]
            );
        } catch (\Throwable $e) {
            // A concurrent creator won the unique key between the check above and the insert.
            $won = $this->database->fetchOne('SELECT id FROM doc_templates WHERE template_key = ? AND client_id = ?', [$key, $clientId]);
            if ($won !== null) {
                throw new \InvalidArgumentException('A template with the key "' . $key . '" already exists in that scope.', 0, $e);
            }
            throw $e;
        }

        return $this->mustTemplate((int) $r->insertId);
    }

    public function template(int $templateId): ?DocumentTemplate
    {
        $row = $this->database->fetchOne('SELECT * FROM doc_templates WHERE id = ?', [$templateId]);

        return $row === null ? null : self::templateFrom($row);
    }

    public function findTemplate(string $key, int $clientId = 0): ?DocumentTemplate
    {
        $row = $this->database->fetchOne('SELECT * FROM doc_templates WHERE template_key = ? AND client_id = ?', [$key, $clientId]);

        return $row === null ? null : self::templateFrom($row);
    }

    public function templates(?int $clientId = null, bool $includeArchived = false): array
    {
        $where = [];
        $params = [];
        if ($clientId !== null) {
            $where[] = 'client_id = ?';
            $params[] = $clientId;
        }
        if (!$includeArchived) {
            $where[] = 'archived_at IS NULL';
        }
        $rows = $this->database->fetchAll(
            'SELECT * FROM doc_templates' . ($where ? ' WHERE ' . implode(' AND ', $where) : '') . ' ORDER BY template_key, client_id',
            $params
        );

        return array_map(self::templateFrom(...), $rows);
    }

    public function archiveTemplate(int $templateId, ?int $actorUserId = null): DocumentTemplate
    {
        return TransactionGuard::run($this->database, function () use ($templateId, $actorUserId): DocumentTemplate {
            $t = $this->lockTemplate($templateId);
            if (!$t->isArchived()) {
                $this->database->execute('UPDATE doc_templates SET archived_at = ? WHERE id = ? AND archived_at IS NULL', [$this->now(), $templateId]);
                $this->audit?->log(self::EVENT_ARCHIVED, $actorUserId, 'document_template', $templateId, 'archive', 'Document template "' . $t->key . '" archived', ['template_key' => $t->key, 'client_id' => $t->clientId]);
            }

            return $this->mustTemplate($templateId);
        }, $this->audit);
    }

    public function createDraft(int $templateId, string $body, array $meta = [], ?int $actorUserId = null, string $note = '', ?int $basedOnVersionId = null, string $source = self::SOURCE_CUSTOM): DocumentTemplateVersion
    {
        TemplateRules::body($body);
        $metaJson = TemplateRules::meta($meta);
        $source = TemplateRules::source($source);
        $hash = DocumentContentHash::compute($body, $meta);

        return $this->database->transaction(function () use ($templateId, $body, $metaJson, $hash, $actorUserId, $note, $basedOnVersionId, $source): DocumentTemplateVersion {
            $t = $this->lockTemplate($templateId);
            if ($t->isArchived()) {
                throw new VersionStateException('Template "' . $t->key . '" is archived; it takes no new version.');
            }
            if ($this->draft($templateId) !== null) {
                throw new VersionStateException('Template "' . $t->key . '" already has a draft; edit or discard it first.');
            }
            if ($basedOnVersionId === null) {
                $basedOnVersionId = $this->publishedVersion($templateId)?->id;
            } elseif ($this->version($basedOnVersionId) === null) {
                throw new \InvalidArgumentException('The version this draft is based on does not exist.');
            }
            $next = (int) ($this->database->fetchOne('SELECT COALESCE(MAX(version_no), 0) + 1 AS n FROM doc_template_versions WHERE template_id = ?', [$templateId])['n'] ?? 1);
            $now = $this->now();
            $r = $this->database->execute(
                'INSERT INTO doc_template_versions (template_id, version_no, state, source, body, meta_json, content_hash, based_on_version_id, change_note, author_user_id, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$templateId, $next, self::STATE_DRAFT, $source, $body, $metaJson, $hash, $basedOnVersionId, TemplateRules::note($note), $actorUserId, $now, $now]
            );

            return $this->mustVersion((int) $r->insertId);
        });
    }

    public function updateDraft(int $versionId, string $body, array $meta = [], ?int $actorUserId = null, ?string $note = null): DocumentTemplateVersion
    {
        TemplateRules::body($body);
        $metaJson = TemplateRules::meta($meta);
        $hash = DocumentContentHash::compute($body, $meta);
        $v = $this->mustVersion($versionId);
        if (!$v->isDraft()) {
            throw new VersionStateException('Version ' . $v->versionNo . ' is ' . $v->state . ' and cannot be edited; start a new draft instead.');
        }
        $r = $this->database->execute(
            "UPDATE doc_template_versions SET body = ?, meta_json = ?, content_hash = ?, change_note = COALESCE(?, change_note), author_user_id = COALESCE(?, author_user_id), updated_at = ?
             WHERE id = ? AND state = 'draft'",
            [$body, $metaJson, $hash, TemplateRules::note($note), $actorUserId, $this->now(), $versionId]
        );
        if ($r->affectedRows < 1 && $this->mustVersion($versionId)->state !== self::STATE_DRAFT) {
            // Someone published or archived it between the read and the write.
            throw new VersionStateException('Version ' . $v->versionNo . ' is no longer a draft and was not changed.');
        }

        return $this->mustVersion($versionId);
    }

    public function publish(int $versionId, ?int $actorUserId = null): DocumentTemplateVersion
    {
        $first = $this->mustVersion($versionId);

        return TransactionGuard::run($this->database, function () use ($first, $versionId, $actorUserId): DocumentTemplateVersion {
            $t = $this->lockTemplate($first->templateId);
            $v = $this->mustVersion($versionId);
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
            $previous = $this->publishedVersion($v->templateId);
            $this->database->execute(
                "UPDATE doc_template_versions SET state = 'archived', archived_at = ? WHERE template_id = ? AND state = 'published'",
                [$now, $v->templateId]
            );
            $r = $this->database->execute(
                "UPDATE doc_template_versions SET state = 'published', published_at = ?, published_by = ?, updated_at = ? WHERE id = ? AND state = 'draft'",
                [$now, $actorUserId, $now, $versionId]
            );
            if ($r->affectedRows !== 1) {
                throw new VersionStateException('The version changed while it was being published; nothing was published.');
            }
            $this->audit?->log(
                self::EVENT_PUBLISHED,
                $actorUserId,
                'document_template',
                $v->templateId,
                'publish',
                'Document template "' . $t->key . '" version ' . $v->versionNo . ' published',
                [
                    'template_key' => $t->key, 'client_id' => $t->clientId, 'version_id' => $v->id, 'version_no' => $v->versionNo,
                    'content_hash' => $v->contentHash, 'source' => $v->source,
                    'replaced_version_no' => $previous?->versionNo, 'based_on_version_id' => $v->basedOnVersionId,
                ]
            );

            return $this->mustVersion($versionId);
        }, $this->audit);
    }

    public function archiveVersion(int $versionId, ?int $actorUserId = null): DocumentTemplateVersion
    {
        $first = $this->mustVersion($versionId);

        return TransactionGuard::run($this->database, function () use ($first, $versionId, $actorUserId): DocumentTemplateVersion {
            $t = $this->lockTemplate($first->templateId);
            $v = $this->mustVersion($versionId);
            if ($v->state !== self::STATE_ARCHIVED) {
                $this->database->execute(
                    "UPDATE doc_template_versions SET state = 'archived', archived_at = ? WHERE id = ? AND state IN ('draft', 'published')",
                    [$this->now(), $versionId]
                );
                $this->audit?->log(
                    self::EVENT_ARCHIVED,
                    $actorUserId,
                    'document_template',
                    $v->templateId,
                    'archive_version',
                    'Document template "' . $t->key . '" version ' . $v->versionNo . ' archived (was ' . $v->state . ')',
                    ['template_key' => $t->key, 'client_id' => $t->clientId, 'version_id' => $v->id, 'version_no' => $v->versionNo, 'content_hash' => $v->contentHash, 'was' => $v->state]
                );
            }

            return $this->mustVersion($versionId);
        }, $this->audit);
    }

    public function version(int $versionId): ?DocumentTemplateVersion
    {
        $row = $this->database->fetchOne('SELECT * FROM doc_template_versions WHERE id = ?', [$versionId]);

        return $row === null ? null : self::versionFrom($row);
    }

    public function versions(int $templateId): array
    {
        $rows = $this->database->fetchAll('SELECT * FROM doc_template_versions WHERE template_id = ? ORDER BY version_no DESC', [$templateId]);

        return array_map(self::versionFrom(...), $rows);
    }

    public function publishedVersion(int $templateId): ?DocumentTemplateVersion
    {
        $row = $this->database->fetchOne("SELECT * FROM doc_template_versions WHERE template_id = ? AND state = 'published' ORDER BY version_no DESC LIMIT 1", [$templateId]);

        return $row === null ? null : self::versionFrom($row);
    }

    public function draft(int $templateId): ?DocumentTemplateVersion
    {
        $row = $this->database->fetchOne("SELECT * FROM doc_template_versions WHERE template_id = ? AND state = 'draft' ORDER BY version_no DESC LIMIT 1", [$templateId]);

        return $row === null ? null : self::versionFrom($row);
    }

    public function verify(int $versionId): bool
    {
        $v = $this->version($versionId);

        return $v !== null && hash_equals($v->contentHash, DocumentContentHash::compute($v->body, $v->meta));
    }

    // ------------------------------------------------------------------------------------------------------------

    private function lockTemplate(int $templateId): DocumentTemplate
    {
        $row = $this->database->fetchOne('SELECT * FROM doc_templates WHERE id = ? FOR UPDATE', [$templateId]);
        if ($row === null) {
            throw new \InvalidArgumentException('Unknown template ' . $templateId . '.');
        }

        return self::templateFrom($row);
    }

    private function mustTemplate(int $id): DocumentTemplate
    {
        return $this->template($id) ?? throw new \InvalidArgumentException('Unknown template ' . $id . '.');
    }

    private function mustVersion(int $id): DocumentTemplateVersion
    {
        return $this->version($id) ?? throw new \InvalidArgumentException('Unknown template version ' . $id . '.');
    }

    private function now(): string
    {
        return $this->clock->now()->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s');
    }

    /** @param array<string,mixed> $r */
    private static function templateFrom(array $r): DocumentTemplate
    {
        return new DocumentTemplate(
            (int) $r['id'],
            (string) $r['template_key'],
            (int) $r['client_id'],
            (string) $r['doc_type'],
            (string) $r['title'],
            $r['created_by'] === null ? null : (int) $r['created_by'],
            (string) $r['created_at'],
            $r['archived_at'] === null ? null : (string) $r['archived_at'],
        );
    }

    /** @param array<string,mixed> $r */
    private static function versionFrom(array $r): DocumentTemplateVersion
    {
        $meta = json_decode((string) ($r['meta_json'] ?? '{}'), true);

        return new DocumentTemplateVersion(
            (int) $r['id'],
            (int) $r['template_id'],
            (int) $r['version_no'],
            (string) $r['state'],
            (string) $r['source'],
            (string) $r['body'],
            is_array($meta) ? $meta : [],
            (string) $r['content_hash'],
            $r['based_on_version_id'] === null ? null : (int) $r['based_on_version_id'],
            $r['change_note'] === null ? null : (string) $r['change_note'],
            $r['author_user_id'] === null ? null : (int) $r['author_user_id'],
            (string) $r['created_at'],
            $r['published_at'] === null ? null : (string) $r['published_at'],
            $r['published_by'] === null ? null : (int) $r['published_by'],
            $r['archived_at'] === null ? null : (string) $r['archived_at'],
        );
    }
}
