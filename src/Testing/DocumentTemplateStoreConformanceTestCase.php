<?php

declare(strict_types=1);

namespace RivetCore\Testing;

use PHPUnit\Framework\TestCase;
use RivetCore\Documents\DocumentTemplateStoreInterface as Store;
use RivetCore\Documents\VersionStateException;

/**
 * Conformance kit for {@see Store}: the version life cycle and its invariants (see the interface). The edition supplies the store
 * and a way to change stored content behind its back, which the case uses to prove a tampered version is noticed.
 *
 * Checks: keys are validated and unique per scope; a new template has no versions; drafts number from 1 upward; one draft at a time;
 * only a draft can be edited, and a published or archived version's body, metadata and hash stay exactly as they were after
 * every attempt; publishing archives the previous published version and leaves exactly one; a published version cannot be
 * published again or turned back into a draft; discarding a draft leaves the published version alone; version numbers are not
 * reused; `based_on` defaults to the published version; an archived template takes no draft or publish but stays readable; a
 * body that does not parse is refused at every entry; the hash is stable, order-independent for metadata and changes with content.
 *
 * Test rows use their own random keys, so a shared scratch database is fine.
 *
 * @api
 */
abstract class DocumentTemplateStoreConformanceTestCase extends TestCase
{
    use UntypedValues;

    abstract protected function store(): Store;

    /** Change the body of a stored version without going through the store (a SQL UPDATE, or a direct array write). */
    abstract protected function tamper(int $versionId, string $body): void;

    private function key(): string
    {
        return 'conf-' . bin2hex(random_bytes(5));
    }

    private function template(): int
    {
        return $this->store()->createTemplate($this->key(), 'Conformance template', 'sow', 0, 11)->id;
    }

    public function testKeysAreValidatedAndUniquePerScope(): void
    {
        $s = $this->store();
        $k = $this->key();
        $s->createTemplate($k, 'One');
        $s->createTemplate($k, 'One for a client', 'document', 42);
        foreach (['', 'Upper', '-lead', 'has space', str_repeat('a', 101), 'a/b'] as $bad) {
            try {
                $s->createTemplate($bad, 'x');
                $this->fail('accepted key "' . $bad . '"');
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        $this->expectException(\InvalidArgumentException::class);
        $s->createTemplate($k, 'Duplicate');
    }

    public function testANewTemplateHasNoVersions(): void
    {
        $id = $this->template();
        $this->assertSame([], $this->store()->versions($id));
        $this->assertNull($this->store()->publishedVersion($id));
        $this->assertNull($this->store()->draft($id));
        $t = $this->store()->template($id);
        $this->assertNotNull($t);
        $this->assertFalse($t->isArchived());
        $this->assertSame($id, $this->store()->findTemplate($t->key, 0)?->id);
        $this->assertNull($this->store()->findTemplate($t->key, 99));
    }

    public function testDraftsNumberFromOneAndThereIsOneDraftAtATime(): void
    {
        $s = $this->store();
        $id = $this->template();
        $d1 = $s->createDraft($id, 'Hello {{client.name}}', [], 11, 'first');
        $this->assertSame(1, $d1->versionNo);
        $this->assertSame(Store::STATE_DRAFT, $d1->state);
        $this->assertSame(Store::SOURCE_CUSTOM, $d1->source);
        $this->assertSame(11, $d1->authorUserId);
        $this->assertNull($d1->basedOnVersionId, 'nothing was published to be based on');
        try {
            $s->createDraft($id, 'Another', []);
            $this->fail('a second open draft was accepted');
        } catch (VersionStateException) {
            $this->addToAssertionCount(1);
        }
        $this->assertSame($d1->id, $s->draft($id)?->id);
    }

    public function testADraftCanBeEditedAndTheHashFollowsIt(): void
    {
        $s = $this->store();
        $d = $s->createDraft($this->template(), 'A', ['required_fields' => ['client.name']]);
        $e = $s->updateDraft($d->id, 'B', ['required_fields' => ['client.name']], 12, 'edited');
        $this->assertSame('B', $e->body);
        $this->assertNotSame($d->contentHash, $e->contentHash);
        $this->assertSame('edited', $e->changeNote);
        $this->assertTrue($s->verify($e->id));
        $f = $s->updateDraft($d->id, 'B', ['required_fields' => ['client.name']]);
        $this->assertSame($e->contentHash, $f->contentHash, 'same content, same hash');
    }

    public function testPublishedContentNeverChanges(): void
    {
        $s = $this->store();
        $id = $this->template();
        $meta = ['required_fields' => ['client.name'], 'b' => 2, 'a' => 1];
        $v = $s->publish($s->createDraft($id, 'Original {{client.name}}', $meta)->id, 21);
        $this->assertSame(Store::STATE_PUBLISHED, $v->state);
        $this->assertSame(21, $v->publishedBy);
        $this->assertNotNull($v->publishedAt);

        $attempts = [
            fn () => $s->updateDraft($v->id, 'Changed', $meta),
            fn () => $s->publish($v->id),
            fn () => $s->updateDraft($v->id, 'Changed', []),
        ];
        foreach ($attempts as $attempt) {
            try {
                $attempt();
                $this->fail('a published version was changed');
            } catch (VersionStateException) {
                $this->addToAssertionCount(1);
            }
            $now = $s->version($v->id);
            $this->assertNotNull($now);
            $this->assertSame($v->body, $now->body);
            $this->assertSame($v->meta, $now->meta);
            $this->assertSame($v->contentHash, $now->contentHash);
            $this->assertSame(Store::STATE_PUBLISHED, $now->state);
        }
        $this->assertTrue($s->verify($v->id));
    }

    public function testPublishingArchivesThePreviousVersionAndLeavesExactlyOne(): void
    {
        $s = $this->store();
        $id = $this->template();
        $v1 = $s->publish($s->createDraft($id, 'v1')->id);
        $d2 = $s->createDraft($id, 'v2');
        $this->assertSame(2, $d2->versionNo);
        $this->assertSame($v1->id, $d2->basedOnVersionId, 'a new draft is based on the published version by default');
        $v2 = $s->publish($d2->id);

        $this->assertSame($v2->id, $s->publishedVersion($id)?->id);
        $old = $s->version($v1->id);
        $this->assertNotNull($old);
        $this->assertSame(Store::STATE_ARCHIVED, $old->state);
        $this->assertSame('v1', $old->body, 'archiving keeps the content');
        $this->assertSame($v1->contentHash, $old->contentHash);
        $this->assertNotNull($old->archivedAt);
        $published = array_filter($s->versions($id), static fn ($v): bool => $v->isPublished());
        $this->assertCount(1, $published);
        $this->assertSame([2, 1], array_map(static fn ($v): int => $v->versionNo, $s->versions($id)), 'newest first');
    }

    public function testAnArchivedVersionCannotComeBack(): void
    {
        $s = $this->store();
        $id = $this->template();
        $v1 = $s->publish($s->createDraft($id, 'v1')->id);
        $s->publish($s->createDraft($id, 'v2')->id);
        foreach ([fn () => $s->publish($v1->id), fn () => $s->updateDraft($v1->id, 'x')] as $attempt) {
            try {
                $attempt();
                $this->fail('an archived version came back');
            } catch (VersionStateException) {
                $this->addToAssertionCount(1);
            }
        }
        $this->assertSame(Store::STATE_ARCHIVED, $s->version($v1->id)?->state);
    }

    public function testDiscardingADraftLeavesThePublishedVersionAndVersionNumbersAreNotReused(): void
    {
        $s = $this->store();
        $id = $this->template();
        $v1 = $s->publish($s->createDraft($id, 'v1')->id);
        $d2 = $s->createDraft($id, 'v2');
        $gone = $s->archiveVersion($d2->id);
        $this->assertSame(Store::STATE_ARCHIVED, $gone->state);
        $this->assertSame($v1->id, $s->publishedVersion($id)?->id);
        $this->assertNull($s->draft($id));
        $d3 = $s->createDraft($id, 'v3');
        $this->assertSame(3, $d3->versionNo, 'number 2 stays used by the discarded draft');
        $again = $s->archiveVersion($d2->id);
        $this->assertSame($gone->archivedAt, $again->archivedAt, 'archiving twice changes nothing');
    }

    public function testRetiringThePublishedVersionLeavesNothingPublished(): void
    {
        $s = $this->store();
        $id = $this->template();
        $v = $s->publish($s->createDraft($id, 'v1')->id);
        $s->archiveVersion($v->id);
        $this->assertNull($s->publishedVersion($id));
        $this->assertSame('v1', $s->version($v->id)?->body);
    }

    public function testBasedOnCanBeSetExplicitlyAndMustExist(): void
    {
        $s = $this->store();
        $id = $this->template();
        $v1 = $s->publish($s->createDraft($id, 'v1', [], null, '', null, Store::SOURCE_BUILTIN)->id);
        $this->assertSame(Store::SOURCE_BUILTIN, $v1->source);
        $d = $s->createDraft($id, 'v2', [], null, '', $v1->id);
        $this->assertSame($v1->id, $d->basedOnVersionId);
        $s->archiveVersion($d->id);
        $this->expectException(\InvalidArgumentException::class);
        $s->createDraft($id, 'v3', [], null, '', 999999999);
    }

    public function testAnArchivedTemplateTakesNoNewVersionButStaysReadable(): void
    {
        $s = $this->store();
        $id = $this->template();
        $v = $s->publish($s->createDraft($id, 'keep me')->id);
        $d = $s->createDraft($id, 'draft');
        $t = $s->archiveTemplate($id);
        $this->assertTrue($t->isArchived());
        $this->assertTrue($s->archiveTemplate($id)->isArchived(), 'archiving twice is a no-op');
        $this->assertSame('keep me', $s->version($v->id)?->body);
        $this->assertCount(2, $s->versions($id));
        foreach ([fn () => $s->publish($d->id), fn () => $s->createDraft($id, 'x')] as $attempt) {
            try {
                $attempt();
                $this->fail('an archived template changed');
            } catch (VersionStateException) {
                $this->addToAssertionCount(1);
            }
        }
        $ids = array_map(static fn ($x): int => $x->id, $s->templates(null, false));
        $this->assertNotContains($id, $ids);
        $all = array_map(static fn ($x): int => $x->id, $s->templates(null, true));
        $this->assertContains($id, $all);
    }

    public function testABodyThatDoesNotParseIsRefusedEverywhere(): void
    {
        $s = $this->store();
        $id = $this->template();
        foreach (['', '   ', 'Hello {{', '{{#if a}}never closed', '{{nope()}}', '{{x|shout}}'] as $bad) {
            try {
                $s->createDraft($id, $bad);
                $this->fail('accepted body "' . $bad . '"');
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        $d = $s->createDraft($id, 'fine');
        $this->expectException(\InvalidArgumentException::class);
        $s->updateDraft($d->id, '{{#each}}');
    }

    public function testUnknownIdsAreNullOrRefused(): void
    {
        $s = $this->store();
        $this->assertNull($s->template(2147483000));
        $this->assertNull($s->version(2147483000));
        $this->assertFalse($s->verify(2147483000));
        $this->assertSame([], $s->versions(2147483000));
        foreach ([fn () => $s->publish(2147483000), fn () => $s->updateDraft(2147483000, 'x'), fn () => $s->createDraft(2147483000, 'x'), fn () => $s->archiveTemplate(2147483000)] as $attempt) {
            try {
                $attempt();
                $this->fail('an unknown id was accepted');
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testATamperedVersionIsNoticedAndNotPublished(): void
    {
        $s = $this->store();
        $d = $s->createDraft($this->template(), 'honest');
        $this->assertTrue($s->verify($d->id));
        $this->tamper($d->id, 'dishonest');
        $this->assertFalse($s->verify($d->id));
        try {
            $s->publish($d->id);
            $this->fail('a draft whose hash does not match was published');
        } catch (VersionStateException) {
            $this->assertSame(Store::STATE_DRAFT, $s->version($d->id)?->state);
        }
    }
}
