<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Documents;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RivetCore\Documents\Merge;
use RivetCore\Documents\MergeException;
use RivetCore\Documents\MergeOptions;

final class MergeTest extends TestCase
{
    /** @return array<string,mixed> */
    private static function ctx(): array
    {
        return [
            'client' => ['name' => 'Acme & Sons <Ltd>', 'phone' => '', 'vip' => true, 'closed' => false, 'tier' => 'gold', 'zero' => 0],
            'project' => ['name' => 'Office "move"', 'start' => '2026-03-09', 'budget' => 12345.5, 'tags' => ['a', 'b']],
            'lines' => [
                ['name' => 'Switch', 'qty' => 2, 'price' => 1200],
                ['name' => 'Cabling <cat6>', 'qty' => 40],
            ],
            'plain' => ['x', 'y'],
        ];
    }

    private static function r(string $t, ?MergeOptions $o = null, ?array $ctx = null): string
    {
        return Merge::render($t, $ctx ?? self::ctx(), $o)->output;
    }

    // ---- values, escaping, XSS

    public function testPathsAndFilters(): void
    {
        self::assertSame('Acme &amp; Sons &lt;Ltd&gt;|ACME &amp; SONS &lt;LTD&gt;', self::r('{{client.name}}|{{client.name|upper}}'));
        self::assertSame('Switch', self::r('{{lines.0.name}}'));
        self::assertSame('-', self::r('{{client.phone|default:"-"}}'));
        self::assertSame('n/a', self::r('{{client.nope|default:"n/a"}}'));
        self::assertSame('Acme …', self::r('{{client.name|truncate:6}}'));
        self::assertSame('12,345.50|12,346|1,200.00', self::r('{{project.budget|number:2}}|{{project.budget|number:0}}|{{lines.0.price|number:2}}'));
        self::assertSame('Yes|No', self::r('{{client.vip}}|{{client.closed}}'));
        self::assertSame('["a","b"]', html_entity_decode(self::r('{{project.tags}}')));
        self::assertSame('0', self::r('{{client.zero}}'));
    }

    public function testDateFilterIsStrictAndNeverReadsTheClock(): void
    {
        self::assertSame('9 Mar 2026', self::r('{{project.start|date:"j M Y"}}'));
        self::assertSame('2026-03-09 23:30', self::r('{{d|date:"Y-m-d H:i"}}', null, ['d' => '2026-03-10T01:30:00+02:00']), 'converted to UTC');
        self::assertSame('now', self::r('{{d|date:"Y"}}', null, ['d' => 'now']), 'relative words are not parsed, the value is left alone');
        self::assertSame('tomorrow', self::r('{{d|date:"Y"}}', null, ['d' => 'tomorrow']));
        self::assertSame('2026-13-45', self::r('{{d|date:"Y"}}', null, ['d' => '2026-13-45']));
        self::assertSame('x', self::r('{{d|number:2}}', null, ['d' => 'x']));
    }

    public function testEveryValueIsHtmlEscapedByDefault(): void
    {
        $evil = ['v' => '<script>alert(1)</script>"\'><img src=x onerror=alert(1)>&amp;'];
        $out = self::r('<p title="{{v}}">{{v}}</p>', null, $evil);
        self::assertStringNotContainsString('<script', $out);
        self::assertStringNotContainsString('<img', $out);
        self::assertStringNotContainsString('"\'>', $out);
        self::assertStringContainsString('&lt;script&gt;', $out);
        self::assertStringContainsString('&amp;amp;', $out, 'an existing entity is escaped, not trusted');
        // the template's own markup is the author's and stays
        self::assertStringStartsWith('<p title="', $out);
    }

    public function testEscapingAppliesAfterFiltersAndInsideEachAndMarkers(): void
    {
        $evil = ['v' => '<b>x</b>', 'list' => [['n' => '<i>']]];
        self::assertSame('&lt;B&gt;X&lt;/B&gt;', self::r('{{v|upper}}', null, $evil));
        self::assertSame('&lt;i&gt;', self::r('{{#each list}}{{this.n}}{{/each}}', null, $evil));
        self::assertSame('&lt;b&gt;x&lt;/b&gt;', self::r('{{#if v == "<b>x</b>"}}{{v}}{{/if}}', null, $evil));
        $o = new MergeOptions(missingMarker: '[missing <{path}>]');
        self::assertSame('[missing &lt;a.b&gt;]', self::r('{{a.b}}', $o, []));
        self::assertSame('&lt;&lt;x&gt;&gt;', self::r('{{v|default:"<<x>>"}}', null, []));
    }

    public function testNoRawFilterExists(): void
    {
        foreach (['raw', 'safe', 'html', 'unescaped', 'json'] as $f) {
            self::assertNotSame([], Merge::validate('{{client.name|' . $f . '}}'), $f);
        }
        self::assertNotSame([], Merge::validate('{{{client.name}}}'));
    }

    public function testTextModeDoesNotEscapeButStripsControlCharacters(): void
    {
        $o = new MergeOptions(escapeHtml: false);
        self::assertSame('<b> & "q"', self::r('{{v}}', $o, ['v' => "<b> & \"q\"\x00\x07"]));
        self::assertSame("a\tb\nc", self::r('{{v}}', $o, ['v' => "a\tb\nc"]));
        self::assertSame('ab', self::r('{{v}}', null, ['v' => "a\x00b"]));
    }

    public function testInvalidUtf8InAValueIsReplacedNotRaised(): void
    {
        $out = self::r('{{v}}', null, ['v' => "ok\xC3\x28bad"]);
        self::assertTrue(mb_check_encoding($out, 'UTF-8'));
        self::assertStringStartsWith('ok', $out);
    }

    public function testObjectsAndOtherNonDataValuesAreUnreachable(): void
    {
        $o = new class() {
            public string $secret = 'nope';

            public function __toString(): string
            {
                return 'boom';
            }
        };
        $r = Merge::render('[{{a.secret}}][{{a}}][{{f}}]', ['a' => $o, 'f' => static fn () => 'x'], new MergeOptions());
        self::assertSame('[][][]', $r->output);
        self::assertSame(['a.secret', 'a', 'f'], $r->missing);
    }

    public function testTemplatesCannotRunCodeOrReachTheOutside(): void
    {
        foreach (['{{system("id")}}', '{{ `id` }}', '{{include "/etc/passwd"}}', '{{file_get_contents("/etc/passwd")}}', '{{<?php echo 1 ?>}}', '{{a|system}}', '{{a.b()}}', '{{../x}}', '{{ $x }}', '{{a[0]}}'] as $t) {
            self::assertNotSame([], Merge::validate($t), $t);
            $this->expectedFailure($t);
        }
        // a path named like a function is only ever a key lookup
        self::assertSame('', self::r('{{system}}{{file_get_contents}}', null, []));
        self::assertSame('x', self::r('{{system}}', null, ['system' => 'x']));
    }

    private function expectedFailure(string $t): void
    {
        try {
            Merge::render($t, []);
            self::fail('rendered ' . $t);
        } catch (MergeException) {
            self::addToAssertionCount(1);
        }
    }

    // ---- unknown / missing values

    public function testMissingValuesAreReportedNotSilentlyBlank(): void
    {
        $r = Merge::render('A {{client.name}} B {{client.fax}} C {{project.owner.name}} D {{client.fax}} E {{client.nope|default:"-"}}', self::ctx());
        self::assertSame('A Acme &amp; Sons &lt;Ltd&gt; B  C  D  E -', $r->output);
        self::assertSame(['client.fax', 'project.owner.name'], $r->missing, 'distinct, first-use order; a default counts as found');
        self::assertFalse($r->isComplete());
        self::assertTrue(Merge::render('{{client.name}}', self::ctx())->isComplete());
    }

    public function testNullIsMissingButEmptyStringAndFalseArePresent(): void
    {
        $r = Merge::render('{{a}}{{b}}{{c}}', ['a' => null, 'b' => '', 'c' => false]);
        self::assertSame('No', $r->output);
        self::assertSame(['a'], $r->missing);
    }

    public function testMissingMarker(): void
    {
        $r = Merge::render('Dear {{client.contact}},', self::ctx(), new MergeOptions(missingMarker: '[[{path}?]]'));
        self::assertSame('Dear [[client.contact?]],', $r->output);
        self::assertSame(['client.contact'], $r->missing);
    }

    public function testMissingEachListIsReported(): void
    {
        $r = Merge::render('{{#each things}}x{{/each}}{{#each plain}}{{this}}{{/each}}', self::ctx());
        self::assertSame('xy', $r->output);
        self::assertSame(['things'], $r->missing);
    }

    // ---- conditionals

    public function testIfElseAndUnless(): void
    {
        self::assertSame('VIP', self::r('{{#if client.vip}}VIP{{else}}std{{/if}}'));
        self::assertSame('std', self::r('{{#if client.closed}}VIP{{else}}std{{/if}}'));
        self::assertSame('std', self::r('{{#if client.phone}}VIP{{else}}std{{/if}}'), 'empty string is absent');
        self::assertSame('std', self::r('{{#if client.nope}}VIP{{else}}std{{/if}}'), 'a missing value is absent, and an optional section is not reported');
        self::assertSame('Z', self::r('{{#if client.zero}}Z{{/if}}'), '0 is present');
        self::assertSame('ph', self::r('{{#unless client.phone}}ph{{/unless}}'));
        self::assertSame('', self::r('{{#unless client.vip}}ph{{/unless}}'));
        self::assertSame('a', self::r('{{#unless client.vip}}no{{else}}a{{/unless}}'));
        self::assertSame([], Merge::render('{{#if client.nope}}x{{/if}}', self::ctx())->missing);
    }

    public function testEqualityConditions(): void
    {
        self::assertSame('G', self::r('{{#if client.tier == "gold"}}G{{else}}-{{/if}}'));
        self::assertSame('-', self::r('{{#if client.tier == "silver"}}G{{else}}-{{/if}}'));
        self::assertSame('N', self::r('{{#if client.tier != "silver"}}N{{/if}}'));
        self::assertSame('N', self::r('{{#if client.nope != "silver"}}N{{/if}}'), 'missing is not equal to anything');
        self::assertSame('', self::r('{{#if client.nope == ""}}E{{/if}}'));
        self::assertSame('Y', self::r('{{#if lines.0.qty == "2"}}Y{{/if}}'), 'compared as text');
        self::assertSame('Y', self::r('{{#if client.vip == "Yes"}}Y{{/if}}'));
        self::assertSame('Q', self::r('{{#if v == "say \"hi\""}}Q{{/if}}', null, ['v' => 'say "hi"']));
        self::assertSame('P', self::r('{{#if v == "a|b"}}P{{/if}}', null, ['v' => 'a|b']));
    }

    public function testNestedBlocks(): void
    {
        $t = '{{#if client.vip}}{{#each lines}}[{{@number}}:{{this.name}}{{#if this.price}} {{this.price}}{{else}} -{{/if}}]{{/each}}{{/if}}';
        self::assertSame('[1:Switch 1200][2:Cabling &lt;cat6&gt; -]', self::r($t));
    }

    #[DataProvider('badBlocks')]
    public function testBadBlocksAreRejected(string $t): void
    {
        self::assertNotSame([], Merge::validate($t));
        $this->expectException(MergeException::class);
        Merge::render($t, []);
    }

    /** @return array<string,array{string}> */
    public static function badBlocks(): array
    {
        return [
            'unclosed if' => ['{{#if a}}x'],
            'unclosed each' => ['{{#each a}}x'],
            'stray close' => ['x{{/if}}'],
            'crossed' => ['{{#if a}}{{#each b}}{{/if}}{{/each}}'],
            'wrong close' => ['{{#if a}}x{{/each}}'],
            'else outside' => ['x{{else}}y'],
            'else in each' => ['{{#each a}}x{{else}}y{{/each}}'],
            'two elses' => ['{{#if a}}x{{else}}y{{else}}z{{/if}}'],
            'unknown block' => ['{{#with a}}x{{/with}}'],
            'if without path' => ['{{#if}}x{{/if}}'],
            'if bad operator' => ['{{#if a > "1"}}x{{/if}}'],
            'if unquoted literal' => ['{{#if a == 1}}x{{/if}}'],
            'if expression' => ['{{#if a && b}}x{{/if}}'],
            'each with filter' => ['{{#each a|upper}}x{{/each}}'],
            'each index' => ['{{#each @index}}x{{/each}}'],
            'unbalanced open' => ['hello {{ name'],
            'unbalanced between' => ['{{a}} {{ b {{c}}'],
        ];
    }

    // ---- each

    public function testEachWithThisAndCounters(): void
    {
        self::assertSame('0:x,1:y,', self::r('{{#each plain}}{{@index}}:{{this}},{{/each}}'));
        self::assertSame('1.Switch(2) 2.Cabling &lt;cat6&gt;(40) ', self::r('{{#each lines}}{{@number}}.{{this.name}}({{this.qty}}) {{/each}}'));
        self::assertSame('Acme &amp; Sons &lt;Ltd&gt;!Acme &amp; Sons &lt;Ltd&gt;!', self::r('{{#each plain}}{{client.name}}!{{/each}}'), 'root paths still resolve inside a block');
        self::assertSame('', self::r('{{#each client.name}}x{{/each}}'), 'a scalar is not a list');
        self::assertSame('', self::r('{{#each empty}}x{{/each}}', null, ['empty' => []]));
        self::assertSame('x', self::r('{{this}}{{@index}}x', null, []), 'outside a block, this and @index are simply missing');
    }

    public function testMissingValueInsideEachNamesTheItem(): void
    {
        $r = Merge::render('{{#each lines}}{{this.price}}|{{/each}}', self::ctx());
        self::assertSame('1200||', $r->output);
        self::assertSame(['lines.1.price'], $r->missing);
    }

    public function testNestedEachAndThisIsTheInnermost(): void
    {
        $c = ['rows' => [['n' => 'a', 'cells' => ['1', '2']], ['n' => 'b', 'cells' => ['3']]]];
        self::assertSame('a:1,2,|b:3,|', self::r('{{#each rows}}{{this.n}}:{{#each this.cells}}{{this}},{{/each}}|{{/each}}', null, $c));
    }

    // ---- partials

    public function testPartialsAreIncludedWithTheSameContextAndEscaping(): void
    {
        $o = new MergeOptions(partials: ['footer' => '<footer>{{client.name}}</footer>', 'line' => '{{this.name}}']);
        self::assertSame('x<footer>Acme &amp; Sons &lt;Ltd&gt;</footer>', self::r('x{{> footer}}', $o));
        self::assertSame('Switch;Cabling &lt;cat6&gt;;', self::r('{{#each lines}}{{> line}};{{/each}}', $o));
    }

    public function testPartialsCanIncludePartialsUpToTheLimit(): void
    {
        $p = ['a' => 'A{{> b}}', 'b' => 'B{{> c}}', 'c' => 'C'];
        self::assertSame('ABC', self::r('{{> a}}', new MergeOptions(partials: $p)));
        $this->expectException(MergeException::class);
        self::r('{{> a}}', new MergeOptions(partials: $p, maxPartialDepth: 2));
    }

    public function testPartialLoopsAreStoppedAtRenderAndFoundByValidate(): void
    {
        $o = new MergeOptions(partials: ['a' => '{{> b}}', 'b' => '{{> a}}', 'self' => 'x{{> self}}']);
        self::assertNotSame([], Merge::validate('{{> a}}', $o));
        self::assertStringContainsString('loop', implode(' ', Merge::validate('{{> self}}', $o)));
        $this->expectException(MergeException::class);
        self::r('{{> a}}', $o);
    }

    public function testUnknownPartialIsAnErrorEverywhere(): void
    {
        self::assertSame(['Unknown partial "nope".'], Merge::validate('{{> nope}}'));
        $this->expectException(MergeException::class);
        self::r('{{> nope}}');
    }

    public function testPartialKeysAreRestricted(): void
    {
        foreach (['{{> ../etc/passwd}}', '{{> /etc/passwd}}', '{{>}}', '{{> a b}}', '{{> http://x}}'] as $t) {
            self::assertNotSame([], Merge::validate($t), $t);
        }
        $this->expectException(\InvalidArgumentException::class);
        new MergeOptions(partials: ['../x' => 'y']);
    }

    public function testPartialsDoNotLeakIntoEachOtherOrChangeOutputBetweenCalls(): void
    {
        $o = new MergeOptions(partials: ['p' => '{{#if client.vip}}V{{/if}}']);
        self::assertSame(self::r('{{> p}}{{> p}}', $o), self::r('{{> p}}{{> p}}', $o));
        self::assertSame('VV', self::r('{{> p}}{{> p}}', $o));
    }

    public function testValidateReportsErrorsInsideAPartial(): void
    {
        $o = new MergeOptions(partials: ['bad' => '{{#if a}}open']);
        self::assertStringContainsString('Partial "bad"', implode(' ', Merge::validate('{{> bad}}', $o)));
    }

    // ---- limits

    public function testTemplateSizeLimit(): void
    {
        $this->expectException(MergeException::class);
        self::r(str_repeat('a', 101), new MergeOptions(maxTemplateBytes: 100));
    }

    public function testTagCountLimit(): void
    {
        $this->expectException(MergeException::class);
        self::r(str_repeat('{{a}}', 11), new MergeOptions(maxTags: 10));
    }

    public function testOutputSizeLimitIsEnforcedWhileRendering(): void
    {
        $this->expectException(MergeException::class);
        $this->expectExceptionMessageMatches('/larger than 1000 bytes/');
        self::r('{{v}}{{v}}', new MergeOptions(maxOutputBytes: 1000), ['v' => str_repeat('x', 600)]);
    }

    public function testHugeValueDoesNotSlipUnderTheLimitByEscaping(): void
    {
        $this->expectException(MergeException::class);
        self::r('{{v}}', new MergeOptions(maxOutputBytes: 1000), ['v' => str_repeat('<', 300)]); // 300 chars become 1200 bytes
    }

    public function testStepLimitStopsAFanOut(): void
    {
        $o = new MergeOptions(partials: ['l' => '{{#each list}}{{#each list}}{{this}}{{/each}}{{/each}}'], maxSteps: 5000);
        $this->expectException(MergeException::class);
        $this->expectExceptionMessageMatches('/evaluation steps/');
        self::r('{{> l}}', $o, ['list' => range(1, 500)]);
    }

    public function testEachIterationLimit(): void
    {
        $this->expectException(MergeException::class);
        self::r('{{#each list}}x{{/each}}', new MergeOptions(maxIterations: 10), ['list' => range(1, 11)]);
    }

    public function testBlockNestingLimit(): void
    {
        $t = str_repeat('{{#if a}}', 4) . 'x' . str_repeat('{{/if}}', 4);
        self::assertSame('x', self::r($t, new MergeOptions(maxBlockDepth: 5), ['a' => 1]));
        $this->expectException(MergeException::class);
        self::r($t, new MergeOptions(maxBlockDepth: 3), ['a' => 1]);
    }

    public function testOptionsRejectNonsense(): void
    {
        foreach ([['maxOutputBytes' => 0], ['maxSteps' => -1], ['maxPartialDepth' => 11], ['maxPartialDepth' => -1], ['maxIterations' => 0]] as $args) {
            try {
                new MergeOptions(...$args);
                self::fail('accepted ' . json_encode($args));
            } catch (\InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
    }

    public function testInvalidUtf8TemplateIsRejected(): void
    {
        $this->expectException(MergeException::class);
        self::r("bad \xC3\x28 template");
    }

    // ---- syntax

    public function testCommentsAreDropped(): void
    {
        self::assertSame('ab', self::r('a{{! a note, with no braces }}b'));
    }

    public function testWhitespaceInsideTagsIsIgnored(): void
    {
        self::assertSame('Switch', self::r("{{  lines.0.name \n | trim }}"));
    }

    public function testEmptyTemplateRendersEmptyButDoesNotValidate(): void
    {
        self::assertSame('', self::r(''));
        self::assertSame(['The template is empty.'], Merge::validate('  '));
    }

    public function testPathsAndPartialKeysIntrospection(): void
    {
        $t = '{{a.b}} {{#if c == "x"}}{{d|upper}}{{else}}{{a.b}}{{/if}}{{#each e}}{{this.f}}{{/each}}{{> p1}}{{> p2}}{{> p1}}';
        self::assertSame(['a.b', 'c', 'd', 'e', 'this.f'], Merge::paths($t));
        self::assertSame(['p1', 'p2'], Merge::partialKeys($t));
    }

    // ---- determinism

    public function testSameInputSameBytes(): void
    {
        $t = '{{#each lines}}{{@number}} {{this.name|upper}} {{this.price|number:2|default:"-"}}{{/each}}{{project.start|date:"D, d M Y"}}{{> p}}';
        $o = new MergeOptions(partials: ['p' => '{{client.name}}']);
        $a = Merge::render($t, self::ctx(), $o);
        usleep(1100000);
        $b = Merge::render($t, self::ctx(), $o);
        self::assertSame($a->output, $b->output);
        self::assertSame($a->missing, $b->missing);
        self::assertSame(hash('sha256', $a->output), hash('sha256', $b->output));
    }

    public function testRenderingDoesNotChangeTheContext(): void
    {
        $c = self::ctx();
        $copy = $c;
        Merge::render('{{#each lines}}{{this.name}}{{/each}}{{client.name|upper}}', $c);
        self::assertSame($copy, $c);
    }
}
