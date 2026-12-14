<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Documents;

use RivetCore\Documents\DocumentTemplateStoreInterface;
use RivetCore\Testing\DocumentTemplateStoreConformanceTestCase;
use RivetCore\Testing\InMemoryDocumentTemplateStore;

/** The store kit against the in-memory store an edition's own tests can use. */
final class InMemoryDocumentTemplateStoreTest extends DocumentTemplateStoreConformanceTestCase
{
    private ?InMemoryDocumentTemplateStore $store = null;

    protected function store(): DocumentTemplateStoreInterface
    {
        return $this->store ??= new InMemoryDocumentTemplateStore();
    }

    protected function tamper(int $versionId, string $body): void
    {
        ($this->store ??= new InMemoryDocumentTemplateStore())->tamper($versionId, $body);
    }
}
