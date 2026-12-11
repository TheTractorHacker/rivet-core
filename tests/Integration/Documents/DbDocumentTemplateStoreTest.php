<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Documents;

use RivetCore\Audit\AuditService;
use RivetCore\Audit\Migration\Migration0001AuditEvents;
use RivetCore\Documents\DbDocumentTemplateStore;
use RivetCore\Documents\DocumentTemplateStoreInterface;
use RivetCore\Documents\Migration\Migration0059DocumentTemplates;
use RivetCore\Documents\VersionStateException;
use RivetCore\Support\NullRequestContext;
use RivetCore\Testing\DocumentTemplateStoreConformanceTestCase;
use RivetCore\Tests\Support\FixedClock;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\ScratchDb;

/** The store kit against the real tables (scratch MariaDB/MySQL), plus what only a database can show: SQL-level immutability, rollback and audit. */
final class DbDocumentTemplateStoreTest extends DocumentTemplateStoreConformanceTestCase
{
    private MysqliDatabase $db;
    private DbDocumentTemplateStore $store;

    protected function setUp(): void
    {
        $m = ScratchDb::connect();
        if ($m === null) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME not set (scratch DB required).');
        }
        $this->db = new MysqliDatabase($m);
        (new Migration0001AuditEvents())->up($this->db);
        (new Migration0059DocumentTemplates())->up($this->db);
        $this->store = new DbDocumentTemplateStore($this->db, new FixedClock(), new AuditService($this->db, new NullRequestContext()));
    }

    protected function store(): DocumentTemplateStoreInterface
    {
        return $this->store;
    }

    protected function tamper(int $versionId, string $body): void
    {
        $this->db->execute('UPDATE doc_template_versions SET body = ? WHERE id = ?', [$body, $versionId]);
    }

    private function audit(string $type): array
    {
        return $this->db->fetchAll('SELECT * FROM audit_events WHERE event_type = ? ORDER BY audit_id', [$type]);
    }

    public function testPublishingWritesOneAuditRowWithTheHashAndNoBody(): void
    {
        $key = 'aud-' . bin2hex(random_bytes(4));
        $t = $this->store->createTemplate($key, 'Audited', 'sow', 3, 9);
        $v1 = $this->store->publish($this->store->createDraft($t->id, 'SECRET-LOOKING BODY {{x}}', [], 9)->id, 9);
        $before = count($this->audit('document.template_published'));
        $v2 = $this->store->publish($this->store->createDraft($t->id, 'second', [], 9)->id, 10);
        $rows = $this->audit('document.template_published');
        $this->assertCount($before + 1, $rows);
        $row = end($rows);
        $this->assertSame('10', (string) $row['actor_user_id']);
        $this->assertSame('document_template', $row['entity_type']);
        $this->assertSame((string) $t->id, $row['entity_id']);
        $meta = json_decode((string) $row['metadata_json'], true);
        $this->assertSame($v2->contentHash, $meta['content_hash']);
        $this->assertSame($key, $meta['template_key']);
        $this->assertSame(2, $meta['version_no']);
        $this->assertSame(1, $meta['replaced_version_no']);
        $this->assertSame($v1->id, $meta['based_on_version_id']);
        $this->assertStringNotContainsString('SECRET-LOOKING', (string) $row['metadata_json']);
        $this->assertStringNotContainsString('second', (string) $row['metadata_json']);
    }

    public function testAFailedPublishLeavesNoAuditRowAndNoStateChange(): void
    {
        $t = $this->store->createTemplate('fail-' . bin2hex(random_bytes(4)), 'Fails');
        $v = $this->store->publish($this->store->createDraft($t->id, 'v1')->id);
        $d = $this->store->createDraft($t->id, 'v2');
        $before = count($this->audit('document.template_published'));
        // Make the audit insert fail: drop the table the audit row goes into, inside a savepoint-free test by renaming.
        $this->db->execute('RENAME TABLE audit_events TO audit_events_gone');
        try {
            $this->store->publish($d->id);
            $this->fail('publish succeeded without being able to audit it');
        } catch (\Throwable $e) {
            $this->assertNotInstanceOf(VersionStateException::class, $e);
        } finally {
            $this->db->execute('RENAME TABLE audit_events_gone TO audit_events');
        }
        $this->assertSame($before, count($this->audit('document.template_published')));
        $this->assertSame(DocumentTemplateStoreInterface::STATE_DRAFT, $this->store->version($d->id)?->state, 'rolled back: still a draft');
        $this->assertSame($v->id, $this->store->publishedVersion($t->id)?->id, 'rolled back: the old version is still published');
    }

    public function testArchivingIsAudited(): void
    {
        $t = $this->store->createTemplate('arc-' . bin2hex(random_bytes(4)), 'Archive me');
        $v = $this->store->publish($this->store->createDraft($t->id, 'v1')->id);
        $n = count($this->audit('document.template_archived'));
        $this->store->archiveVersion($v->id, 4);
        $this->store->archiveVersion($v->id, 4);   // no second row for a no-op
        $this->store->archiveTemplate($t->id, 4);
        $this->store->archiveTemplate($t->id, 4);
        $rows = $this->audit('document.template_archived');
        $this->assertCount($n + 2, $rows);
        $this->assertSame('archive_version', $rows[$n]['action']);
        $this->assertSame('archive', $rows[$n + 1]['action']);
    }

    public function testTheOnlyContentWritingStatementIsGuardedByTheDraftState(): void
    {
        // A concurrent publish between the read and the write cannot be rewritten: simulate by publishing, then driving the same SQL the store uses.
        $t = $this->store->createTemplate('race-' . bin2hex(random_bytes(4)), 'Race');
        $d = $this->store->createDraft($t->id, 'draft');
        $this->store->publish($d->id);
        $r = $this->db->execute("UPDATE doc_template_versions SET body = 'x' WHERE id = ? AND state = 'draft'", [$d->id]);
        $this->assertSame(0, $r->affectedRows);
        $this->assertSame('draft', $this->store->version($d->id)?->body);
        $this->assertTrue($this->store->verify($d->id));
        $src = (string) file_get_contents(__DIR__ . '/../../../src/Documents/DbDocumentTemplateStore.php');
        preg_match_all('/UPDATE doc_template_versions SET ([^=]+)=/', $src, $m);
        $setsBody = array_filter($m[0], static fn (string $s): bool => str_contains($s, 'body'));
        $this->assertCount(1, $setsBody, 'exactly one statement writes the body');
        $this->assertMatchesRegularExpression('/SET body = \?.*?AND state = \'draft\'/s', $src);
    }

    public function testAMetadataRoundTripKeepsTheHashVerifiable(): void
    {
        $t = $this->store->createTemplate('meta-' . bin2hex(random_bytes(4)), 'Meta');
        $meta = ['required_fields' => ['client.name', 'project.name'], 'ünï' => 'ç', 'n' => 1.0, 'nested' => ['b' => [], 'a' => [1, 2]]];
        $v = $this->store->createDraft($t->id, 'Body {{client.name}} ✓', $meta);
        $this->assertTrue($this->store->verify($v->id));
        $this->assertSame('Body {{client.name}} ✓', $this->store->version($v->id)?->body);
        $this->assertSame($meta['required_fields'], $this->store->version($v->id)?->meta['required_fields']);
    }

    public function testTwoConnectionsCannotBothOpenADraft(): void
    {
        $other = new DbDocumentTemplateStore(new MysqliDatabase(ScratchDb::connect() ?? throw new \RuntimeException()), new FixedClock());
        $t = $this->store->createTemplate('two-' . bin2hex(random_bytes(4)), 'Two');
        $this->store->createDraft($t->id, 'first');
        $this->expectException(VersionStateException::class);
        $other->createDraft($t->id, 'second');
    }

    public function testListingFiltersByScope(): void
    {
        $k = 'scope-' . bin2hex(random_bytes(4));
        $a = $this->store->createTemplate($k, 'Org');
        $b = $this->store->createTemplate($k, 'Client 9', 'document', 9);
        $ids9 = array_map(static fn ($t): int => $t->id, $this->store->templates(9));
        $this->assertContains($b->id, $ids9);
        $this->assertNotContains($a->id, $ids9);
        $all = array_map(static fn ($t): int => $t->id, $this->store->templates());
        $this->assertContains($a->id, $all);
        $this->assertContains($b->id, $all);
    }
}
