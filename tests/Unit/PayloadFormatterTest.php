<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RivetCore\Webhooks\EventSummary;
use RivetCore\Webhooks\FormattedPayload;
use RivetCore\Webhooks\PayloadFormatter;
use RivetCore\Webhooks\PayloadTemplate;

final class PayloadFormatterTest extends TestCase
{
    private const TS = '2026-01-02T03:04:05Z';
    private const TYPES = [
        'ticket.created', 'ticket.replied', 'ticket.resolved', 'sla.breached', 'approval.requested', 'workflow.onboarding_started',
        'workflow.action_failed', 'asset.warranty_expiring', 'auth.login_failed', 'backup.failed', 'invoice.overdue',
        'vault.credential_revealed', 'custom.thing_happened',
    ];
    private const JSON_FORMATS = ['slack', 'slack_attachments', 'teams', 'discord', 'gotify', 'telegram', 'matrix', 'matrix_hookshot', 'apprise'];

    /** @return array<string,mixed> */
    private static function opts(): array
    {
        return ['chat_id' => '-1001234567890', 'app_name' => 'RivetIT', 'template' => '{"t":"{{summary.title}}","s":"{{summary.summary}}"}'];
    }

    /** @return array<string,mixed> */
    private static function event(string $type, ?array $data = null): array
    {
        return ['event' => $type, 'timestamp' => self::TS, 'data' => $data ?? PayloadTemplate::sampleContext($type)['data']];
    }

    /** @return array<string,mixed> */
    private static function hostile(): array
    {
        return [
            'ticket_number' => "TCK-1\x00", 'ticket_subject' => "<script>alert(1)</script> <!channel> <@U123> @everyone @here [x](http://evil.example) *b* `c` _i_ ~s~ |p| \x00\x1b\u{202E} \u{1F600} \u{00e9}\u{4e2d}\u{6587} \"q\" 'a' \\ &amp; " . str_repeat('A', 100000),
            'ticket_priority' => 'Critical', 'ticket_status' => '<b>Open</b>', 'client_name' => str_repeat('C', 5000) . "\n\r\nInjected: 1",
            'assigned_to_user_name' => "Bob\r\nX-Evil: 1", 'summary' => str_repeat("\u{1F4A5}", 6000), 'action' => '<i>x</i>', 'entity_type' => '`y`',
            'password' => 'S3CRET-VALUE', 'api_token' => 'S3CRET-VALUE', 'nested' => ['password' => 'S3CRET-VALUE', 'a' => 'ok'],
            'url' => 'javascript:alert(1)', 'bad_utf8' => "\xC3\x28 bad",
        ];
    }

    public function testJsonFormatIsByteIdenticalToTheLegacyEnvelope(): void
    {
        $data = ['ticket_id' => 1, 'ticket_subject' => 'héllo/wörld 😀', 'tags' => ['a', 'b'], 'empty' => [], 'f' => 1.5, 'n' => null, 'b' => true];
        $legacy = json_encode(['event' => 'ticket.created', 'timestamp' => self::TS, 'data' => $data], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $p = PayloadFormatter::format('json', ['event' => 'ticket.created', 'timestamp' => self::TS, 'data' => $data]);
        self::assertSame($legacy, $p->body);
        self::assertSame('application/json', $p->contentType);
        self::assertSame([], $p->headers);
        self::assertSame('{"event":"ticket.created","timestamp":"2026-01-02T03:04:05Z","data":{"ticket_id":1,"ticket_subject":"héllo/wörld 😀","tags":["a","b"],"empty":[],"f":1.5,"n":null,"b":true}}', $p->body);
    }

    public function testJsonFormatSurvivesInvalidUtf8(): void
    {
        $p = PayloadFormatter::format('json', self::event('x.y', ['bad' => "\xC3\x28"]));
        self::assertNotNull(json_decode($p->body, true));
    }

    /** @return iterable<string,array{string}> */
    public static function typeProvider(): iterable
    {
        foreach (self::TYPES as $t) {
            yield $t => [$t];
        }
    }

    #[DataProvider('typeProvider')]
    public function testEveryFormatProducesValidOutputForSampleEvents(string $type): void
    {
        foreach (PayloadFormatter::FORMATS as $format) {
            $p = PayloadFormatter::format($format, self::event($type), self::opts());
            self::assertInstanceOf(FormattedPayload::class, $p);
            self::assertNotSame('', $p->body, "$format $type");
            if (in_array($format, self::JSON_FORMATS, true) || $format === 'json') {
                self::assertIsArray(json_decode($p->body, true), "$format $type");
                self::assertSame(JSON_ERROR_NONE, json_last_error());
            }
        }
        $t = PayloadFormatter::format('template', self::event($type), self::opts());
        self::assertSame('application/json; charset=utf-8', $t->contentType);
        self::assertIsArray(json_decode($t->body, true));
    }

    public function testHostileContentIsContainedInEveryFormat(): void
    {
        $event = self::event('ticket.created', self::hostile());
        foreach (PayloadFormatter::FORMATS as $format) {
            $p = PayloadFormatter::format($format, $event, self::opts());
            if ($format !== 'json') {
                self::assertStringNotContainsString('S3CRET-VALUE', $p->body, $format);
                self::assertStringNotContainsString("\0", $p->body, $format);
                self::assertStringNotContainsString("\x1b", $p->body, $format);
                self::assertLessThan(120000, strlen($p->body), $format . ' size');
            }
            foreach ($p->headers as $k => $v) {
                self::assertDoesNotMatchRegularExpression('/[\x00-\x1F\x7F]/', $k . $v, "$format header");
            }
            if (in_array($format, self::JSON_FORMATS, true)) {
                self::assertIsArray(json_decode($p->body, true), $format);
            }
        }
    }

    public function testSlackLimitsAndEscaping(): void
    {
        $j = json_decode(PayloadFormatter::format('slack', self::event('ticket.created', self::hostile()))->body, true);
        self::assertLessThanOrEqual(150, mb_strlen($j['blocks'][0]['text']['text']));
        self::assertLessThanOrEqual(3000, mb_strlen($j['blocks'][1]['text']['text']));
        self::assertLessThanOrEqual(10, count($j['blocks'][1]['fields'] ?? []));
        self::assertStringNotContainsString('<', $j['text']);
        self::assertStringNotContainsString('@everyone', $j['text']);
        self::assertStringContainsString("@\u{200B}everyone", $j['text']);
        self::assertFalse($j['mrkdwn']);
        self::assertNull($j['blocks'][2]['elements'][0]['url'] ?? null, 'javascript: url is dropped');
    }

    public function testSlackAttachmentsForMattermostAndRocketChat(): void
    {
        $j = json_decode(PayloadFormatter::format('slack_attachments', self::event('ticket.created', self::hostile()))->body, true);
        self::assertArrayNotHasKey('blocks', $j);
        $a = $j['attachments'][0];
        self::assertStringNotContainsString('<', $a['text'] . $a['title'] . $j['text']);
        self::assertStringNotContainsString('](http', $a['text']);
        self::assertSame('#d00000', $a['color']);
        self::assertLessThanOrEqual(10, count($a['fields']));
    }

    public function testTeamsAdaptiveCard(): void
    {
        $j = json_decode(PayloadFormatter::format('teams', self::event('ticket.created', self::hostile()))->body, true);
        self::assertSame('message', $j['type']);
        $card = $j['attachments'][0]['content'];
        self::assertSame('AdaptiveCard', $card['type']);
        foreach ($card['body'] as $b) {
            $texts = isset($b['facts']) ? array_merge(array_column($b['facts'], 'title'), array_column($b['facts'], 'value')) : [$b['text']];
            foreach ($texts as $t) {
                self::assertStringNotContainsString('<', $t);
                self::assertDoesNotMatchRegularExpression('/(?<!\\\\)\[x\]\(/', $t);
            }
        }
        self::assertLessThan(28000, strlen(json_encode($j)));
    }

    public function testDiscordLimits(): void
    {
        $ev = self::hostile();
        $ev['extra1'] = str_repeat('x', 3000);
        $j = json_decode(PayloadFormatter::format('discord', self::event('custom.thing', $ev), ['content' => str_repeat('c', 5000), 'username' => 'Bot'])->body, true);
        self::assertLessThanOrEqual(2000, mb_strlen($j['content']));
        self::assertSame(['parse' => []], $j['allowed_mentions']);
        $e = $j['embeds'][0];
        self::assertLessThanOrEqual(256, mb_strlen($e['title']));
        self::assertLessThanOrEqual(4096, mb_strlen($e['description']));
        self::assertLessThanOrEqual(25, count($e['fields'] ?? []));
        $total = mb_strlen($e['title']) + mb_strlen($e['description']) + mb_strlen($e['footer']['text']);
        foreach ($e['fields'] ?? [] as $f) {
            self::assertLessThanOrEqual(256, mb_strlen($f['name']));
            self::assertLessThanOrEqual(1024, mb_strlen($f['value']));
            $total += mb_strlen($f['name']) + mb_strlen($f['value']);
        }
        self::assertLessThanOrEqual(6000, $total);
        self::assertSame(self::TS, $e['timestamp']);
        self::assertStringNotContainsString('<script', $e['description']);
        self::assertArrayNotHasKey('url', $e, 'unsafe url dropped');
    }

    public function testNtfyHeadersAndBody(): void
    {
        $p = PayloadFormatter::format('ntfy', self::event('ticket.created', self::hostile() + ['ticket_url' => 'https://x.example/t/1']), ['ntfy_tags' => 'a b,c<d>,e', 'link_url' => 'https://helpdesk.example.com/t/9']);
        self::assertSame('text/plain; charset=utf-8', $p->contentType);
        self::assertLessThanOrEqual(4096, strlen($p->body));
        self::assertSame('5', $p->headers['Priority']);
        self::assertSame('rotating_light,ab,cd,e', $p->headers['Tags']);
        self::assertSame('https://helpdesk.example.com/t/9', $p->headers['Click']);
        self::assertMatchesRegularExpression('/^[\x20-\x7E]*$/', $p->headers['Title']);
        self::assertSame('4', PayloadFormatter::format('ntfy', self::event('ticket.created'), ['ntfy_priority' => 4])->headers['Priority']);
    }

    public function testNtfyEncodesNonAsciiTitleAsEncodedWord(): void
    {
        $p = PayloadFormatter::format('ntfy', self::event('ticket.created', ['ticket_number' => '1', 'ticket_subject' => 'x']), ['test' => true, 'app_name' => 'Rivét']);
        self::assertStringStartsWith('=?UTF-8?B?', $p->headers['Title']);
        self::assertSame('TEST MESSAGE from Rivét', base64_decode(substr($p->headers['Title'], 10, -2)));
    }

    public function testGotifyPriorityAndClickExtra(): void
    {
        $j = json_decode(PayloadFormatter::format('gotify', self::event('ticket.created', ['ticket_subject' => 'x', 'ticket_priority' => 'High', 'url' => 'https://h.example/t/1']))->body, true);
        self::assertSame(6, $j['priority']);
        self::assertSame('https://h.example/t/1', $j['extras']['client::notification']['click']['url']);
        $j = json_decode(PayloadFormatter::format('gotify', self::event('ticket.created'), ['gotify_priority' => 99])->body, true);
        self::assertSame(10, $j['priority']);
    }

    public function testTelegramHtmlEscapingAndLimit(): void
    {
        $j = json_decode(PayloadFormatter::format('telegram', self::event('ticket.created', self::hostile()), ['chat_id' => '-1001234567890'])->body, true);
        self::assertSame(-1001234567890, $j['chat_id']);
        self::assertSame('HTML', $j['parse_mode']);
        self::assertLessThanOrEqual(4096, mb_strlen($j['text']));
        preg_match_all('#</?([a-z]+)#i', $j['text'], $m);
        self::assertSame([], array_diff(array_unique($m[1]), ['b', 'a']));
        self::assertStringContainsString('&lt;script&gt;', $j['text']);
        $c = json_decode(PayloadFormatter::format('telegram', self::event('ticket.created'), ['chat_id' => '@mychannel'])->body, true);
        self::assertSame('@mychannel', $c['chat_id']);
    }

    #[DataProvider('badChatIds')]
    public function testTelegramRequiresValidChatId(string $chat): void
    {
        $this->expectException(\InvalidArgumentException::class);
        PayloadFormatter::format('telegram', self::event('ticket.created'), ['chat_id' => $chat]);
    }

    /** @return iterable<string,array{string}> */
    public static function badChatIds(): iterable
    {
        yield 'empty' => [''];
        yield 'injection' => ['1","x":"y'];
        yield 'text' => ['hello world'];
    }

    public function testMatrixFormats(): void
    {
        $c = json_decode(PayloadFormatter::format('matrix', self::event('ticket.created', self::hostile()))->body, true);
        self::assertSame('m.text', $c['msgtype']);
        self::assertSame('org.matrix.custom.html', $c['format']);
        self::assertStringNotContainsString('<script', $c['formatted_body']);
        self::assertStringContainsString('&lt;script&gt;', $c['formatted_body']);
        $h = json_decode(PayloadFormatter::format('matrix_hookshot', self::event('ticket.created'), ['username' => 'RivetIT'])->body, true);
        self::assertSame(['text', 'html', 'username'], array_keys($h));
    }

    public function testAppriseTypeMapping(): void
    {
        $info = json_decode(PayloadFormatter::format('apprise', self::event('ticket.created', ['ticket_subject' => 's', 'ticket_priority' => 'Low']), ['apprise_tag' => 'a,b<x>'])->body, true);
        self::assertSame('info', $info['type']);
        self::assertSame('a,bx', $info['tag']);
        self::assertSame('failure', json_decode(PayloadFormatter::format('apprise', self::event('backup.failed'))->body, true)['type']);
        self::assertSame('warning', json_decode(PayloadFormatter::format('apprise', self::event('auth.login_failed'))->body, true)['type']);
    }

    public function testFormEncodingFlattensAndRedacts(): void
    {
        $p = PayloadFormatter::format('form', self::event('ticket.created', ['ticket_id' => 5, 'client' => ['name' => 'A&B = C', 'tags' => ['x', 'y']], 'password' => 'S3CRET', 'ok' => true, 'n' => null, 'long' => str_repeat('z', 5000)]));
        self::assertSame('application/x-www-form-urlencoded', $p->contentType);
        $pairs = [];
        foreach (explode('&', $p->body) as $kv) {
            [$k, $v] = explode('=', $kv, 2) + [1 => ''];
            $pairs[rawurldecode($k)] = rawurldecode($v);
        }
        self::assertSame('ticket.created', $pairs['event']);
        self::assertSame('5', $pairs['data.ticket_id']);
        self::assertSame('A&B = C', $pairs['data.client.name']);
        self::assertSame('y', $pairs['data.client.tags.1']);
        self::assertSame('[redacted]', $pairs['data.password']);
        self::assertSame('true', $pairs['data.ok']);
        self::assertSame('', $pairs['data.n']);
        self::assertSame(2000, mb_strlen($pairs['data.long']));
        self::assertStringNotContainsString('S3CRET', $p->body);
    }

    public function testFormCapsKeyCountAndDepth(): void
    {
        $data = [];
        for ($i = 0; $i < 1000; $i++) {
            $data['k' . $i] = $i;
        }
        $p = PayloadFormatter::format('form', self::event('x.y', $data));
        self::assertLessThanOrEqual(200, substr_count($p->body, '='));
    }

    public function testTemplateFormatUsesContextAndRedactsSecrets(): void
    {
        $p = PayloadFormatter::format('template', self::event('x.y', ['password' => 'S3CRET', 'a' => 'b']), ['template' => 'pw={{data.password}} a={{data.a}} t={{summary.title|upper}}', 'template_encoding' => 'text']);
        self::assertSame('pw=[redacted] a=b t=X Y', $p->body);
        self::assertSame('text/plain; charset=utf-8', $p->contentType);
        $f = PayloadFormatter::format('template', self::event('x.y', ['a' => 'b c']), ['template' => 'a={{data.a}}', 'template_encoding' => 'form']);
        self::assertSame('a=b%20c', $f->body);
        self::assertSame('application/x-www-form-urlencoded', $f->contentType);
    }

    private const HOSTILE = '<!channel> <url|label> <@U123> @everyone @here @all @bob [x](http://evil.example) *b*';

    /** @return array<string,mixed> */
    private static function templated(string $markup, string $template, string $enc = 'json', array $data = []): array
    {
        $data += ['ticket_subject' => self::HOSTILE];
        $p = PayloadFormatter::format('template', self::event('ticket.created', $data), ['template' => $template, 'template_encoding' => $enc, 'template_markup' => $markup]);

        return $enc === 'json' ? json_decode($p->body, true, 512, JSON_THROW_ON_ERROR) : ['body' => $p->body];
    }

    public function testASlackTemplateEscapesValuesButNotItsOwnText(): void
    {
        $j = self::templated('slack', '{"text":"<!here> *new*: {{data.ticket_subject}}"}');
        self::assertStringStartsWith('<!here> *new*: ', $j['text'], 'the template\'s own markup is the administrator\'s');
        $value = substr($j['text'], strlen('<!here> *new*: '));
        self::assertStringNotContainsString('<', $value);
        self::assertStringContainsString('&lt;!channel&gt;', $value);
        self::assertStringContainsString("&lt;url\u{FF5C}label&gt;", $value, 'a | would set the label of a link');
        self::assertStringContainsString("@\u{200B}everyone", $value);
        self::assertStringContainsString("@\u{200B}bob", $value);
    }

    public function testADiscordAndAMattermostTemplateEscapeValuesForMarkdown(): void
    {
        foreach (['discord', 'mattermost', 'rocketchat'] as $chat) {
            $j = self::templated($chat === 'discord' ? 'discord' : 'markdown', '{"content":"**new** {{data.ticket_subject}}"}');
            self::assertStringStartsWith('**new** ', $j['content'], $chat);
            $value = substr($j['content'], strlen('**new** '));
            self::assertStringNotContainsString('<', $value, $chat);
            self::assertDoesNotMatchRegularExpression('/(?<!\\\\)\[x\]\(/', $value, $chat, 'no live link');
            self::assertStringNotContainsString('@everyone', $value, $chat);
            self::assertStringNotContainsString('@bob', $value, $chat);
            self::assertStringContainsString("@\u{200B}bob", $value, $chat);
        }
    }

    public function testATeamsTemplateEscapesValuesForMarkdown(): void
    {
        $j = self::templated('teams', '{"text":"{{data.ticket_subject}} &"}');
        self::assertStringNotContainsString('<', $j['text']);
        self::assertStringNotContainsString('@all', $j['text']);
        self::assertStringEndsWith(' &', $j['text'], 'the template\'s own & is kept');
    }

    public function testALinkBuiltFromAValueStillWorks(): void
    {
        $url = 'https://tickets.example.test/ticket.php?id=12&tab=notes_a';
        self::assertSame(['text' => '<' . str_replace('&', '&amp;', $url) . '|Open ticket>'], self::templated('slack', '{"text":"<{{data.url}}|Open ticket>"}', 'json', ['url' => $url]), 'Slack entity-escapes the address, as it expects');
        $j = self::templated('markdown', '{"content":"[Open ticket]({{data.url}})"}', 'json', ['url' => 'https://tickets.example.test/t_1(a).php?id=12&x=*']);
        self::assertSame('[Open ticket](https://tickets.example.test/t_1%28a%29.php?id=12&x=*)', $j['content']);
        $j = self::templated('markdown', '{"content":"[Open]({{data.url}})"}', 'json', ['url' => 'https://x.example.test/) @everyone']);
        self::assertStringNotContainsString(') @everyone', $j['content'], 'an address that is not one plain address is escaped like any text');
    }

    public function testTheLiteralOfDefaultAndRawJsonAreHandled(): void
    {
        $t = self::templated('slack', 'x={{data.nothing|default:"<!channel> n/a"}} y={{data.ticket_subject|truncate:12}}', 'text');
        self::assertStringStartsWith('x=<!channel> n/a y=', $t['body'], 'the default is the administrator\'s own text');
        self::assertStringNotContainsString('<', substr($t['body'], strlen('x=<!channel> n/a y=')), 'a filter on a value does not make it the administrator\'s');
        $j = [];
        $j = self::templated('slack', '{"items":{{data.list|json}}}', 'json', ['list' => ['<!channel>', 7]]);
        self::assertSame(['&lt;!channel&gt;', 7], $j['items'], 'strings inside a JSON literal are escaped, numbers kept');
    }

    public function testWithoutAMarkupOnlyTheEncodingEscapes(): void
    {
        $p = PayloadFormatter::format('template', self::event('ticket.created', ['ticket_subject' => '<!channel> @everyone']), ['template' => '{"text":"{{data.ticket_subject}}"}']);
        self::assertSame(['text' => '<!channel> @everyone'], json_decode($p->body, true));
        $this->expectException(\InvalidArgumentException::class);
        PayloadFormatter::format('template', self::event('x.y'), ['template' => 'a', 'template_markup' => 'nope']);
    }

    public function testASingleUsernameMentionIsBrokenInTheBuiltInFormatsToo(): void
    {
        self::assertSame("hi @\u{200B}bob and a@b.example", PayloadFormatter::markdownEscape('hi @bob and a@b.example'));
        self::assertSame("x@\u{200B}everyone", PayloadFormatter::markdownEscape('x@everyone'));
        self::assertSame("@\u{200B}channel @\u{200B}here @\u{200B}all", PayloadFormatter::markdownEscape('@channel @here @all'));
        self::assertSame("@\u{200B}bob", PayloadFormatter::slackEscape('@bob'));
    }

    /** The rule before this change: the four group mentions, wherever they stand. */
    private static function oldRule(string $t): string
    {
        return (string) preg_replace('/@(channel|here|everyone|all)\b/i', "@\u{200B}$1", $t);
    }

    public function testNothingTheOldRuleStoppedPassesNow(): void
    {
        $corpus = ['_@channel', 'x@everyone', 'a1@here', 'https://x.example/@everyone', '(@all)', '*@channel*', '@CHANNEL', 'foo.@here', "tab\t@all", 'name@all.example', '@@everyone', '_@_@here',
            'https://x.example/?u=@channel#@here', '<!channel> <!here> <!everyone> <!subteam^S123> <@U123> <@&987> <@123456> <at>x</at>', 'wow@everyone@here'];
        foreach ($corpus as $text) {
            foreach ([PayloadFormatter::slackEscape($text), PayloadFormatter::markdownEscape($text), PayloadFormatter::markdownEscape($text, true),
                self::templated('slack', '{"t":"{{data.v}}"}', 'json', ['v' => $text])['t'], self::templated('markdown', '{"t":"{{data.v}}"}', 'json', ['v' => $text])['t'],
                self::templated('discord', '{"t":"{{data.v}}"}', 'json', ['v' => $text])['t'], self::templated('teams', '{"t":"{{data.v}}"}', 'json', ['v' => $text])['t']] as $out) {
                self::assertDoesNotMatchRegularExpression('/@(channel|here|everyone|all)\b/i', $out, "live group mention in: $text");
                self::assertStringNotContainsString('<', str_replace(['&lt;'], '', $out), "live angle bracket in: $text");
                self::assertDoesNotMatchRegularExpression('/(?<![\p{L}\p{N}])@[\p{L}\p{N}_]/u', $out, "live single mention in: $text");
            }
            // and wherever the old rule left no live group mention, the new output has none either (it is never weaker)
            if (preg_match('/@(channel|here|everyone|all)\b/i', self::oldRule($text)) === 0) {
                self::assertDoesNotMatchRegularExpression('/@(channel|here|everyone|all)\b/i', PayloadFormatter::markdownEscape($text));
            }
        }
    }

    public function testAnEmailAddressStaysReadableAndSingleNamesAreBroken(): void
    {
        self::assertSame('write to name@company.com', PayloadFormatter::markdownEscape('write to name@company.com'));
        self::assertSame("_@\u{200B}bob", str_replace('\\', '', PayloadFormatter::markdownEscape('_@bob')));
        self::assertSame("(@\u{200B}bob)", str_replace('\\', '', PayloadFormatter::markdownEscape('(@bob)')));
        self::assertSame('mail name@company.com', self::templated('slack', '{"t":"mail {{data.v}}"}', 'json', ['v' => 'name@company.com'])['t']);
    }

    public function testAnAtSignInALinkBuiltFromAValueIsNotAMentionAndKeepsTheAddress(): void
    {
        $url = 'https://tickets.example.test/@everyone/@bob?u=@here#@all';
        $s = self::templated('slack', '{"t":"<{{data.u}}|Open>"}', 'json', ['u' => $url])['t'];
        self::assertSame('<https://tickets.example.test/%40everyone/%40bob?u=%40here#%40all|Open>', $s);
        $m = self::templated('markdown', '{"t":"[Open]({{data.u}})"}', 'json', ['u' => $url])['t'];
        self::assertSame('[Open](https://tickets.example.test/%40everyone/%40bob?u=%40here#%40all)', $m);
        // a user part is the address itself: it is not rewritten as a link (escaped as text), and mailto stays readable
        $u = self::templated('markdown', '{"t":"{{data.u}}"}', 'json', ['u' => 'https://user@host.example/p'])['t'];
        self::assertStringContainsString('user@host', $u);
        self::assertSame('mailto:name@company.com', self::templated('markdown', '{"t":"{{data.u}}"}', 'json', ['u' => 'mailto:name@company.com'])['t']);
        self::assertStringNotContainsString('%40', $u);
    }

    public function testEveryMentionFormIsInert(): void
    {
        $forms = ['<!channel>', '<!here>', '<!everyone>', '<!subteam^S0123|team>', '<@U0123ABC>', '<@U0123|bob>', '<@123456789012345678>', '<@!123456789012345678>', '<@&987654321098765432>', '<#C0123>', '<at>bob</at>', '<at id="0">x</at>'];
        foreach (['slack', 'discord', 'markdown', 'teams'] as $markup) {
            foreach ($forms as $f) {
                $out = self::templated($markup, '{"t":"x {{data.v}} y"}', 'json', ['v' => $f])['t'];
                self::assertStringNotContainsString('<', $out, "$markup: $f");
                self::assertStringNotContainsString('x ' . $f, $out, "$markup: $f");
            }
        }
    }

    public function testADiscordTemplateGetsAnEmptyMentionListUnlessItSetsOne(): void
    {
        $p = PayloadFormatter::format('template', self::event('x.y', ['v' => '@everyone <@&1>']), ['template' => '{"content":"{{data.v}}"}', 'template_markup' => 'discord']);
        $d = json_decode($p->body, true);
        self::assertSame(['parse' => []], $d['allowed_mentions']);
        self::assertStringStartsWith('{"allowed_mentions":{"parse":[]},"content":"', $p->body, 'the template\'s bytes are kept');
        $own = PayloadFormatter::format('template', self::event('x.y'), ['template' => '{"allowed_mentions":{"parse":["users"]},"content":"hi"}', 'template_markup' => 'discord']);
        self::assertSame('{"allowed_mentions":{"parse":["users"]},"content":"hi"}', $own->body, 'the administrator\'s own setting wins');
        $empty = PayloadFormatter::format('template', self::event('x.y'), ['template' => '{}', 'template_markup' => 'discord']);
        self::assertSame('{"allowed_mentions":{"parse":[]}}', $empty->body);
        $other = PayloadFormatter::format('template', self::event('x.y'), ['template' => '{"content":"hi"}', 'template_markup' => 'markdown']);
        self::assertSame('{"content":"hi"}', $other->body, 'only discord gets the key');
        $built = json_decode(PayloadFormatter::format('discord', self::event('x.y', ['v' => '@everyone']))->body, true);
        self::assertSame(['parse' => []], $built['allowed_mentions'], 'the built-in format already carries it');
    }

    private static function body(string $markup, string $tpl, array $data, string $enc = 'json'): string
    {
        return PayloadFormatter::format('template', self::event('x.y', $data), ['template' => $tpl, 'template_encoding' => $enc, 'template_markup' => $markup])->body;
    }

    public function testAMentionSplitOverTwoValuesOrCutByTruncateIsBroken(): void
    {
        foreach (['slack', 'discord', 'markdown', 'teams'] as $m) {
            foreach (['everyone', 'channel', 'here', 'all', 'room'] as $word) {
                $t = json_decode(self::body($m, '{"t":"{{data.a}}{{data.b}}"}', ['a' => '@', 'b' => $word]), true)['t'];
                self::assertDoesNotMatchRegularExpression('/@(channel|here|everyone|all|room)\b/i', $t, "$m: two values, $word");
                $t = json_decode(self::body($m, '{"t":"x {{data.a}}"}', ['a' => 'say @']), true)['t'] . $word;
                self::assertDoesNotMatchRegularExpression('/@(channel|here|everyone|all|room)\b/i', $t, "$m: trailing @ then $word");
                // the template's own @ followed by a value that starts with a group word
                $t = json_decode(self::body($m, '{"t":"@{{data.b}}"}', ['b' => $word . ' now']), true)['t'];
                self::assertDoesNotMatchRegularExpression('/@(channel|here|everyone|all|room)\b/i', $t, "$m: own @ then value $word");
            }
        }
        // the template's own text stays as written
        self::assertSame('{"t":"@channel hi"}', self::body('slack', '{"t":"@channel hi"}', []));
        $t = json_decode(self::body('markdown', '{"t":"{{data.a|truncate:2}}"}', ['a' => '@everyone']), true)['t'];
        self::assertDoesNotMatchRegularExpression('/@(channel|here|everyone|all|room)\b/i', $t);
    }

    public function testOrdinaryDataIsLeftAsItIsAndNothingOutsideMessageTextIsChanged(): void
    {
        $data = ['n' => -5, 'f' => 2.5, 'host' => 'DESKTOP-AB_1', 'tck' => 'TCK-1042', 'ver' => '1.2.3', 'url' => 'https://t.example.test/a_b/@x?q=a&r=(1)', 'img_url' => 'https://t.example.test/i_(1).png', 'name' => 'Ann Lee-Smith'];
        foreach (['slack', 'discord', 'markdown', 'teams'] as $m) {
            $j = json_decode(self::body($m, '{"ts":"{{timestamp}}","n":{{data.n}},"f":{{data.f}},"h":"{{data.host}} {{data.tck}} {{data.ver}}","d":"{{data.url}}","img_url":"{{data.img_url}}","link":{{data.url|json}}}', $data), true);
            self::assertNotNull($j, "$m: valid JSON");
            self::assertSame('2026-01-02T03:04:05Z', $j['ts'], $m);
            self::assertSame([-5, 2.5], [$j['n'], $j['f']], $m);
            self::assertSame('DESKTOP-AB_1 TCK-1042 1.2.3', $j['h'], $m);
            self::assertSame('https://t.example.test/i_(1).png', $j['img_url'], "$m: a value in an address field is left as it is");
        }
        // and a plain message text with a hyphenated word is not littered with backslashes
        self::assertSame('{"t":"fix PC-12 now"}', self::body('markdown', '{"t":"fix {{data.id}} now"}', ['id' => 'PC-12']));
    }

    public function testWhatTheOptionPreventsIsExactlyMentionsAndMarkupInMessageText(): void
    {
        $j = json_decode(self::body('markdown', '{"t":"{{data.v}}"}', ['v' => 'see https://evil.example/x now']), true);
        self::assertStringContainsString('https://evil.example/x', $j['t'], 'a bare address in text is not removed (the chat program may link it)');
        $j = json_decode(self::body('slack', '{"t":"<x|{{data.v}}>"}', ['v' => "a|b\u{202E}c"]), true);
        self::assertSame("<x|a\u{FF5C}b c>", $j['t'], 'a | cannot set the label and a bidi control is cleaned');
    }

    public function testAnAddressValueIsCleanedToo(): void
    {
        $j = json_decode(self::body('markdown', '{"t":"{{data.u}}"}', ['u' => "https://x.example/a\u{202E}b"]), true);
        self::assertStringNotContainsString("\u{202E}", $j['t']);
    }

    public function testJsonFilterEscapesTheKeysOfAnObject(): void
    {
        $j = json_decode(self::body('slack', '{"o":{{data.o|json}}}', ['o' => ['<!channel>' => 'x', 'ok_key' => '<!here>']]), true);
        self::assertSame(['&lt;!channel&gt;', 'ok_key'], array_keys($j['o']));
        self::assertSame('&lt;!here&gt;', $j['o']['ok_key']);
    }

    public function testAMarkupThatIsNotAKnownNameIsAnError(): void
    {
        foreach ([true, ['slack'], 'Slack ', 7, 'html'] as $bad) {
            try {
                PayloadFormatter::format('template', self::event('x.y'), ['template' => 'a', 'template_markup' => $bad]);
                self::fail('expected an error for ' . json_encode($bad));
            } catch (\InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
        self::assertSame('a', PayloadFormatter::format('template', self::event('x.y'), ['template' => 'a', 'template_encoding' => 'text', 'template_markup' => ''])->body, 'empty means none');
    }

    public function testAMatrixRoomMentionIsBroken(): void
    {
        self::assertSame("hi @\u{200B}room", PayloadFormatter::markdownEscape('hi @room'));
        self::assertSame("x@\u{200B}room", PayloadFormatter::slackEscape('x@room'));
    }

    public function testMatrixAndHookshotBreakRoomMentionsAndNtfyAndAppriseAreUnchanged(): void
    {
        $e = self::event('ticket.created', ['ticket_subject' => 'hello @room and @ROOM', 'ticket_number' => 'T-1']);
        foreach (['matrix', 'matrix_hookshot'] as $f) {
            $b = PayloadFormatter::format($f, $e, ['link_url' => 'https://x.example/room'])->body;
            $j = json_decode($b, true);
            $all = json_encode($j, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            self::assertDoesNotMatchRegularExpression('/@room\b/i', (string) $all, $f);
            self::assertStringContainsString("@\u{200B}room", (string) $all, $f);
            self::assertStringContainsString('https://x.example/room', (string) $all, "$f: the address itself is not rewritten");
        }
        // nothing is changed in these two: say so in the docs
        foreach (['ntfy', 'apprise'] as $f) {
            $p = PayloadFormatter::format($f, $e);
            self::assertStringContainsString('@room', $p->body . json_encode($p->headers), $f);
            self::assertStringNotContainsString("@\u{200B}room", $p->body, $f);
        }
    }

    public function testAFieldNameIsMatchedByWholeWordsAndOnlyAnAddressStaysRaw(): void
    {
        $tpl = static fn (string $k): string => '{"' . $k . '":"{{data.v}}"}';
        $out = static fn (string $k, string $v): string => json_decode(self::body('slack', $tpl($k), ['v' => $v]), true)[$k];
        // a real address in an address field is left exactly as it is
        self::assertSame('https://t.example.test/i_(1).png?a=1&b=@x', $out('footer_link', 'https://t.example.test/i_(1).png?a=1&b=@x'));
        self::assertSame('https://t.example.test/a_b', $out('imageUrl', 'https://t.example.test/a_b'));
        self::assertSame('10.0.0.1', $out('ip_address', '10.0.0.1'));
        self::assertSame('ann.lee@example.test', $out('reply-email', 'ann.lee@example.test'));
        // the name is not a whole word, or the value is not an address: it is message text
        foreach ([['curl', 'https://t.example.test/a<b'], ['curl', '<!channel>'], ['footer_link', 'look <!channel> @everyone'], ['ip_address', '@everyone'], ['email_subject', '<!here> hi'],
            ['urlencoded', '@everyone <@U1>'], ['email', '<!channel>']] as [$k, $v]) {
            $o = $out($k, $v);
            self::assertStringNotContainsString('<', $o, "$k: $v");
            self::assertDoesNotMatchRegularExpression('/@(channel|here|everyone|all|room)\b/i', $o, "$k: $v");
        }
    }

    public function testATemplateThatIsNotJsonButIsSentAsJsonIsMessageText(): void
    {
        foreach (['slack', 'discord', 'markdown', 'teams'] as $m) {
            $b = self::body($m, 'Alert: {{data.v}} (id {{data.n}})', ['v' => '<!channel> @everyone', 'n' => -5]);
            self::assertStringNotContainsString('<', str_replace('&lt;', '', $b), $m);
            self::assertDoesNotMatchRegularExpression('/@(channel|here|everyone|all|room)\b/i', $b, $m);
            self::assertStringEndsWith('(id -5)', $b, "$m: a number stays a number");
        }
    }

    public function testTemplateFormatRequiresValidTemplate(): void
    {
        foreach ([[], ['template' => '{{ system("id") }}'], ['template' => '{{x']] as $o) {
            try {
                PayloadFormatter::format('template', self::event('x.y'), $o);
                self::fail('expected exception');
            } catch (\InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
    }

    public function testUnknownFormatThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        PayloadFormatter::format('carrier-pigeon', self::event('x.y'));
    }

    public function testTestOptionAndLinkOverride(): void
    {
        $j = json_decode(PayloadFormatter::format('slack', self::event('ticket.created'), ['test' => true, 'app_name' => 'RivetIT', 'link_url' => 'https://h.example/t/1', 'link_label' => 'Open ticket'])->body, true);
        self::assertSame('TEST MESSAGE from RivetIT', $j['blocks'][0]['text']['text']);
        self::assertSame('https://h.example/t/1', $j['blocks'][2]['elements'][0]['url']);
        self::assertSame('Open ticket', $j['blocks'][2]['elements'][0]['text']['text']);
        $bad = json_decode(PayloadFormatter::format('slack', self::event('ticket.created'), ['link_url' => 'javascript:alert(1)'])->body, true);
        self::assertCount(2, $bad['blocks']);
    }

    public function testEventSummaryFamiliesAndFallbacks(): void
    {
        $t = EventSummary::fromEvent('ticket.created', PayloadTemplate::sampleContext('ticket.created')['data']);
        self::assertSame('New ticket', $t['title']);
        self::assertSame('TCK-1042 Printer on floor 2 is offline', $t['summary']);
        self::assertSame('warning', $t['severity']);
        self::assertSame('Acme Corp', $t['client']);
        self::assertContains(['name' => 'Priority', 'value' => 'High'], $t['fields']);

        $u = EventSummary::fromEvent('widget.sprocket_jammed', ['machine' => 'M7', 'count' => 3, 'ok' => false, 'api_key' => 'k', 'nested' => ['x' => 1]]);
        self::assertSame('Widget sprocket jammed', $u['title']);
        $names = array_column($u['fields'], 'name');
        self::assertContains('Machine', $names);
        self::assertContains('Count', $names);
        self::assertNotContains('Api key', $names);
        self::assertNotContains('Nested', $names);
        self::assertSame('info', $u['severity']);

        self::assertSame('critical', EventSummary::fromEvent('backup.failed', [])['severity']);
        self::assertSame('Event', EventSummary::fromEvent('', [])['title']);
        self::assertLessThanOrEqual(EventSummary::MAX_FIELDS, count(EventSummary::fromEvent('x.y', array_fill_keys(array_map(static fn ($i) => 'k' . $i, range(1, 50)), 'v'))['fields']));
    }
}
