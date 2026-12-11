<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Documents;

use PHPUnit\Framework\TestCase;
use RivetCore\Documents\MergeException;
use RivetCore\Documents\MergeOptions;
use RivetCore\Documents\TemplateRenderer;
use RivetCore\Testing\InMemoryDocumentTemplateStore;
use RivetCore\Testing\InMemoryMergeContextProvider;

final class TemplateRendererTest extends TestCase
{
    private InMemoryDocumentTemplateStore $store;
    private TemplateRenderer $renderer;

    protected function setUp(): void
    {
        $this->store = new InMemoryDocumentTemplateStore();
        $this->renderer = new TemplateRenderer($this->store);
    }

    private function publish(string $key, string $body, array $meta = [], string $type = 'document', int $client = 0): int
    {
        $t = $this->store->createTemplate($key, $key, $type, $client);

        return $this->store->publish($this->store->createDraft($t->id, $body, $meta)->id)->id;
    }

    public function testRendersThePublishedVersionAndReportsWhatItWasMadeFrom(): void
    {
        $vid = $this->publish('sow', '<h1>{{client.name}}</h1>{{> terms}}', ['required_fields' => ['client.name', 'project.lead']]);
        $pid = $this->publish('terms', '<p>Terms for {{client.name}}</p>', [], 'partial');
        $d = $this->renderer->render('sow', ['client' => ['name' => 'A&B']]);
        self::assertSame('<h1>A&amp;B</h1><p>Terms for A&amp;B</p>', $d->output);
        self::assertSame($vid, $d->versionId);
        self::assertSame(1, $d->versionNo);
        self::assertSame($this->store->version($vid)?->contentHash, $d->contentHash);
        self::assertSame([['key' => 'terms', 'version_id' => $pid, 'version_no' => 1, 'content_hash' => $this->store->version($pid)?->contentHash]], $d->partials);
        self::assertSame(['project.lead'], $d->missingRequired);
        self::assertFalse($d->isComplete());
    }

    public function testADraftOrArchivedVersionIsNeverRendered(): void
    {
        $t = $this->store->createTemplate('wip', 'wip');
        $this->store->createDraft($t->id, 'draft only');
        try {
            $this->renderer->render('wip', []);
            self::fail('rendered a draft');
        } catch (\InvalidArgumentException $e) {
            self::assertStringContainsString('No published template', $e->getMessage());
        }
        $v = $this->store->publish($this->store->draft($t->id)?->id ?? 0);
        self::assertSame('draft only', $this->renderer->render('wip', [])->output);
        $d2 = $this->store->createDraft($t->id, 'next edit');
        self::assertSame('draft only', $this->renderer->render('wip', [])->output, 'an unpublished edit stays invisible');
        $this->store->archiveVersion($v->id);
        $this->expectException(\InvalidArgumentException::class);
        $this->renderer->render('wip', []);
    }

    public function testAClientTemplateWinsOverTheOrganisationOneAndSectionsFollowTheSameRule(): void
    {
        $this->publish('letter', 'org {{> sig}}');
        $this->publish('sig', 'org-sig', [], 'partial');
        $this->publish('letter', 'client-7 {{> sig}}', [], 'document', 7);
        $this->publish('sig', 'client-7-sig', [], 'partial', 7);
        self::assertSame('org org-sig', $this->renderer->render('letter', [])->output);
        self::assertSame('client-7 client-7-sig', $this->renderer->render('letter', [], 7)->output);
        self::assertSame('org org-sig', $this->renderer->render('letter', [], 8)->output, 'another client falls back to the organisation');
    }

    public function testAnArchivedTemplateIsNotUsed(): void
    {
        $this->publish('old', 'x');
        $this->store->archiveTemplate($this->store->findTemplate('old')?->id ?? 0);
        $this->expectException(\InvalidArgumentException::class);
        $this->renderer->render('old', []);
    }

    public function testAMissingSectionIsAnError(): void
    {
        $this->publish('a', '{{> nowhere}}');
        $this->expectException(MergeException::class);
        $this->renderer->render('a', []);
    }

    public function testSectionLoopsAreStopped(): void
    {
        $this->publish('a', '{{> b}}', [], 'partial');
        $this->publish('b', '{{> a}}', [], 'partial');
        $this->publish('doc', '{{> a}}');
        $this->expectException(MergeException::class);
        $this->renderer->render('doc', []);
    }

    public function testOptionsPassThroughAndCallerPartialsCannotReplaceStoredOnes(): void
    {
        $this->publish('d', '{{> s}}|{{missing.x}}');
        $this->publish('s', 'stored', [], 'partial');
        $d = $this->renderer->render('d', [], 0, new MergeOptions(partials: ['s' => 'caller'], missingMarker: '?'));
        self::assertSame('stored|?', $d->output);
    }

    public function testRenderForUsesTheProviderAndRefusesAMissingRecord(): void
    {
        $this->publish('hello', 'Hello {{client.name}}');
        $p = new InMemoryMergeContextProvider();
        $p->add('client', 7, ['name' => 'Acme'], [5]);
        self::assertSame('Hello Acme', $this->renderer->renderFor('hello', $p, ['client' => 7], 5)->output);
        $this->expectException(\InvalidArgumentException::class);
        $this->renderer->renderFor('hello', $p, ['client' => 7], 6);
    }
}
