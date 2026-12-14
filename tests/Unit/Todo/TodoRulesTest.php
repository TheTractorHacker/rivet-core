<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Todo;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RivetCore\Todo\TodoRules;

final class TodoRulesTest extends TestCase
{
    public function testTitleIsTrimmedAndLineBreaksBecomeSpaces(): void
    {
        $this->assertSame('Call Bob back', TodoRules::title("  Call Bob\r\n back "));
    }

    public function testTitleLimitIsCountedInCharactersNotBytes(): void
    {
        $this->assertSame(500, mb_strlen(TodoRules::title(str_repeat('é', 500))));
        $this->expectException(\InvalidArgumentException::class);
        TodoRules::title(str_repeat('é', 501));
    }

    #[DataProvider('badTitles')]
    public function testBadTitlesAreRefused(string $t): void
    {
        $this->expectException(\InvalidArgumentException::class);
        TodoRules::title($t);
    }

    /** @return array<string,array{string}> */
    public static function badTitles(): array
    {
        return ['empty' => [''], 'blank' => ["  \n "], 'bad utf8' => ["ab\xC3\x28"]];
    }

    public function testNotesLimitAndEmptyMeansNull(): void
    {
        $this->assertNull(TodoRules::notes(null));
        $this->assertNull(TodoRules::notes('  '));
        $this->assertSame(5000, mb_strlen((string) TodoRules::notes(str_repeat('x', 5000))));
        $this->expectException(\InvalidArgumentException::class);
        TodoRules::notes(str_repeat('x', 5001));
    }

    public function testDueKeywordsAndDates(): void
    {
        $this->assertNull(TodoRules::due(null, '2026-12-14'));
        $this->assertNull(TodoRules::due(' ', '2026-12-14'));
        $this->assertSame('2026-12-14', TodoRules::due('Today', '2026-12-14'));
        $this->assertSame('2026-12-15', TodoRules::due('TOMORROW', '2026-12-14'));
        $this->assertSame('2027-01-01', TodoRules::due('tomorrow', '2026-12-31'), 'year rollover');
        $this->assertSame('2028-03-01', TodoRules::due('tomorrow', '2028-02-29'), 'leap day');
        $this->assertSame('2026-02-03', TodoRules::due('2026-02-03', '2026-12-14'));
    }

    #[DataProvider('badDates')]
    public function testBadDatesAreRefused(string $d): void
    {
        $this->expectException(\InvalidArgumentException::class);
        TodoRules::due($d, '2026-12-14');
    }

    /** @return array<string,array{string}> */
    public static function badDates(): array
    {
        return ['feb 30' => ['2026-02-30'], 'month 13' => ['2026-13-01'], 'wrong format' => ['12/14/2026'], 'junk' => ['soon'], 'time' => ['2026-12-14 10:00']];
    }

    public function testDueState(): void
    {
        $this->assertSame('none', TodoRules::dueState(null, '2026-12-14'));
        $this->assertSame('overdue', TodoRules::dueState('2026-12-13', '2026-12-14'));
        $this->assertSame('today', TodoRules::dueState('2026-12-14', '2026-12-14'));
        $this->assertSame('upcoming', TodoRules::dueState('2026-12-15', '2026-12-14'));
    }

    public function testFlagDoesNotTreatTheStringFalseAsTrue(): void
    {
        $this->assertFalse(TodoRules::flag('false', 'starred'));
        $this->assertFalse(TodoRules::flag('0', 'starred'));
        $this->assertTrue(TodoRules::flag('yes', 'starred'));
        $this->assertTrue(TodoRules::flag(1, 'starred'));
        $this->expectException(\InvalidArgumentException::class);
        TodoRules::flag(['x'], 'starred');
    }

    public function testNonScalarTextIsRefused(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        TodoRules::text(['a'], 'title');
    }

    public function testInvalidUtf8TitleSaysSo(): void
    {
        $this->expectExceptionMessage('not valid text');
        TodoRules::title("bad \xC3\x28");
    }
}
