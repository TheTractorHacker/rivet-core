<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Documents;

use PHPUnit\Framework\TestCase;
use RivetCore\Documents\DocumentContentHash;

final class DocumentContentHashTest extends TestCase
{
    public function testIsSha256HexAndStable(): void
    {
        $h = DocumentContentHash::compute('body', ['a' => 1]);
        self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/D', $h);
        self::assertSame($h, DocumentContentHash::compute('body', ['a' => 1]));
        // pinned so an accidental change of the algorithm is a test failure, not a silent re-hash of every stored version
        self::assertSame(hash('sha256', '4:body|{"a":1}'), $h);
        self::assertSame(hash('sha256', '4:body|{}'), DocumentContentHash::compute('body'));
    }

    public function testMetadataKeyOrderDoesNotMatterButListOrderDoes(): void
    {
        self::assertSame(
            DocumentContentHash::compute('x', ['b' => ['y' => 1, 'x' => 2], 'a' => 1]),
            DocumentContentHash::compute('x', ['a' => 1, 'b' => ['x' => 2, 'y' => 1]])
        );
        self::assertNotSame(
            DocumentContentHash::compute('x', ['r' => ['a', 'b']]),
            DocumentContentHash::compute('x', ['r' => ['b', 'a']])
        );
    }

    public function testBodyAndMetaCannotBeShiftedIntoEachOther(): void
    {
        self::assertNotSame(DocumentContentHash::compute('ab|{}', []), DocumentContentHash::compute('ab', []));
        self::assertNotSame(DocumentContentHash::compute('a', ['k' => 'b']), DocumentContentHash::compute('a{"k":"b"}', []));
    }

    public function testAnyChangeChangesTheHash(): void
    {
        $base = DocumentContentHash::compute('Hello {{a}}', ['required_fields' => ['a']]);
        self::assertNotSame($base, DocumentContentHash::compute('Hello {{a}} ', ['required_fields' => ['a']]));
        self::assertNotSame($base, DocumentContentHash::compute('Hello {{a}}', ['required_fields' => ['b']]));
        self::assertNotSame($base, DocumentContentHash::compute('Hello {{a}}', []));
    }

    public function testUnencodableMetaIsRefused(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        DocumentContentHash::compute('x', ['bad' => NAN]);
    }
}
