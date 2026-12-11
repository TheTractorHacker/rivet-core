<?php

declare(strict_types=1);

namespace RivetCore\Documents;

/**
 * A SAFE, logic-less merge engine for business documents. It is derived from the {@see \RivetCore\Webhooks\PayloadTemplate}
 * grammar (which it leaves untouched) and keeps its promises: no code execution, no function calls, no filesystem or network
 * access, no objects, nothing but the context array and the partials it is given. Pure and deterministic: the same template,
 * context and options always give the same bytes (no clock, no randomness, no locale).
 *
 *   {{path.to.value}}              value at a dotted path (list items by number: quote.lines.0.name)
 *   {{path|default:"-"}}           fallback when the value is missing or empty
 *   {{path|upper|lower|trim}}      case and whitespace filters
 *   {{path|truncate:80}}           cut to 80 characters (ellipsis included)
 *   {{path|number:2}}              1234.5 becomes 1,234.50 (0 to 6 decimals; a non-number is left as is)
 *   {{path|date:"Y-m-d"}}          an ISO 8601 date or date-time re-formatted in UTC (anything else is left as is; "now" is NOT parsed)
 *   {{#if path}}...{{else}}...{{/if}}                   present = not null, not "", not [], not false (0 is present)
 *   {{#if path == "x"}} / {{#if path != "x"}}           equality with a quoted string, compared as text
 *   {{#unless path}}...{{else}}...{{/unless}}           the opposite of #if
 *   {{#each list}}...{{this.name}} {{@number}}...{{/each}}   repeat for each item of a list ({{this}} for a plain item, @index from 0, @number from 1)
 *   {{> key}}                      a reusable section (partial) from {@see MergeOptions::$partials}; partials may include partials up to a depth limit
 *   {{! a comment }}               dropped
 *
 * Merged VALUES are HTML-escaped by default ({@see MergeOptions::$escapeHtml}); template text is the author's own and is
 * emitted as written. There is no "raw" filter on purpose: a value can never inject markup. A value that is missing renders
 * as nothing (or {@see MergeOptions::$missingMarker}) and is REPORTED in {@see MergeResult::$missing}; callers decide whether an
 * incomplete document may be issued. A literal "{{" cannot appear in a template.
 *
 * Limits are in {@see MergeOptions}; breaking one throws {@see MergeException}.
 *
 * @api
 */
final class Merge
{
    public const FILTERS = ['default', 'upper', 'lower', 'trim', 'truncate', 'number', 'date'];
    public const PARTIAL_KEY_RE = '/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/D';

    private const PATH_RE = '/^(?:(?:this|[A-Za-z_][A-Za-z0-9_-]*)(?:\.[A-Za-z0-9_-]+)*|@index|@number)$/D';
    private const JSON_FLAGS = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE;
    private const DATE_RE = '/^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/D';
    private const DATE_FORMAT_RE = '/^[A-Za-z0-9 ,.:\/-]{1,30}$/D';

    /** @var array<string,list<array<string,mixed>>> parsed partials of this run, by key */
    private array $parsedPartials = [];
    private int $steps = 0;
    private int $outLen = 0;
    /** @var array<string,true> */
    private array $missing = [];
    /** @var list<string> */
    private array $out = [];

    /**
     * @param array<string,mixed> $context
     * @throws MergeException when the template is invalid or a limit is broken
     */
    public static function render(string $template, array $context, ?MergeOptions $options = null): MergeResult
    {
        $o = $options ?? new MergeOptions();
        $run = new self($o);
        $nodes = self::parse($template, $o);
        $run->emit($nodes, $context, [], 0);

        return new MergeResult(implode('', $run->out), array_keys($run->missing));
    }

    /**
     * Problems that would stop the template rendering, found without a context: syntax, unknown filters, unknown or cyclic
     * partials, partials nested deeper than the limit.
     *
     * @return list<string> human-readable problems; empty when the template is usable
     */
    public static function validate(string $template, ?MergeOptions $options = null): array
    {
        $o = $options ?? new MergeOptions();
        if (trim($template) === '') {
            return ['The template is empty.'];
        }
        try {
            $nodes = self::parse($template, $o);
        } catch (MergeException $e) {
            return [$e->getMessage()];
        }
        $errors = [];
        $parsed = [];
        $visit = function (array $keys, array $trail) use (&$visit, &$errors, &$parsed, $o): void {
            foreach ($keys as $key) {
                if (in_array($key, $trail, true)) {
                    $errors[] = 'Partials include each other in a loop: ' . implode(' > ', [...$trail, $key]) . '.';
                    continue;
                }
                if (count($trail) + 1 > $o->maxPartialDepth) {
                    $errors[] = 'Partial "' . $key . '" is nested deeper than the limit of ' . $o->maxPartialDepth . '.';
                    continue;
                }
                if (!isset($o->partials[$key])) {
                    $errors[] = 'Unknown partial "' . $key . '".';
                    continue;
                }
                if (!isset($parsed[$key])) {
                    try {
                        $parsed[$key] = self::parse($o->partials[$key], $o);
                    } catch (MergeException $e) {
                        $errors[] = 'Partial "' . $key . '": ' . $e->getMessage();
                        $parsed[$key] = [];
                    }
                }
                $visit(self::collect($parsed[$key], 'partial'), [...$trail, $key]);
            }
        };
        $visit(self::collect($nodes, 'partial'), []);

        return array_values(array_unique($errors));
    }

    /**
     * Distinct data paths the template reads itself (partials not expanded), in first-use order. Paths beginning "this" or
     * "@" are relative to an each-block and are included as written.
     *
     * @return list<string>
     * @throws MergeException when the template cannot be parsed
     */
    public static function paths(string $template, ?MergeOptions $options = null): array
    {
        return self::collect(self::parse($template, $options ?? new MergeOptions()), 'path');
    }

    /**
     * Keys of the partials the template includes directly, in first-use order.
     *
     * @return list<string>
     * @throws MergeException when the template cannot be parsed
     */
    public static function partialKeys(string $template, ?MergeOptions $options = null): array
    {
        return self::collect(self::parse($template, $options ?? new MergeOptions()), 'partial');
    }

    private function __construct(private readonly MergeOptions $o)
    {
    }

    // ---------------------------------------------------------------------------------------------------------- parse

    /**
     * @return list<array<string,mixed>> nodes: {t:text,v} {t:var,path,filters} {t:if,path,op,lit,neg,then,else} {t:each,path,body} {t:partial,key}
     */
    private static function parse(string $src, MergeOptions $o): array
    {
        if (strlen($src) > $o->maxTemplateBytes) {
            throw new MergeException('The template is larger than ' . $o->maxTemplateBytes . ' bytes.');
        }
        if (!mb_check_encoding($src, 'UTF-8')) {
            throw new MergeException('The template is not valid UTF-8.');
        }
        /** @var list<array{kind:string,node:array<string,mixed>,then:list<array<string,mixed>>,else:list<array<string,mixed>>,inElse:bool}> $stack */
        $stack = [['kind' => 'root', 'node' => [], 'then' => [], 'else' => [], 'inElse' => false]];
        $add = static function (array $node) use (&$stack): void {
            $i = count($stack) - 1;
            if ($stack[$i]['inElse']) {
                $stack[$i]['else'][] = $node;
            } else {
                $stack[$i]['then'][] = $node;
            }
        };
        $pos = 0;
        $tags = 0;
        while (preg_match('/\{\{(.*?)\}\}/s', $src, $m, PREG_OFFSET_CAPTURE, $pos) === 1) {
            $start = $m[0][1];
            $literal = substr($src, $pos, $start - $pos);
            if (str_contains($literal, '{{')) {
                throw new MergeException('Unbalanced braces: "{{" without a closing "}}".');
            }
            if ($literal !== '') {
                $add(['t' => 'text', 'v' => $literal]);
            }
            if (++$tags > $o->maxTags) {
                throw new MergeException('Too many tags (max ' . $o->maxTags . ').');
            }
            $inner = trim($m[1][0]);
            $shown = '{{' . self::clip($inner) . '}}';
            $pos = $start + strlen($m[0][0]);

            if ($inner !== '' && $inner[0] === '!') {
                continue;
            }
            if ($inner === 'else') {
                $i = count($stack) - 1;
                if ($stack[$i]['kind'] !== 'if' && $stack[$i]['kind'] !== 'unless' || $stack[$i]['inElse']) {
                    throw new MergeException('Unexpected ' . $shown . ': it belongs inside {{#if}} or {{#unless}}, once.');
                }
                $stack[$i]['inElse'] = true;
                continue;
            }
            if (preg_match('/^\/(if|unless|each)$/D', $inner, $cm) === 1) {
                $i = count($stack) - 1;
                if ($stack[$i]['kind'] !== $cm[1]) {
                    throw new MergeException('Unexpected ' . $shown . ': the open block is ' . ($stack[$i]['kind'] === 'root' ? 'none' : '{{#' . $stack[$i]['kind'] . '}}') . '.');
                }
                $frame = array_pop($stack);
                $node = $frame['node'];
                if ($frame['kind'] === 'each') {
                    $node['body'] = $frame['then'];
                } else {
                    $node['then'] = $frame['then'];
                    $node['else'] = $frame['else'];
                }
                $add($node);
                continue;
            }
            if (preg_match('/^#(if|unless|each)\s+(.+)$/sD', $inner, $bm) === 1) {
                if (count($stack) > $o->maxBlockDepth) {
                    throw new MergeException('Blocks are nested deeper than the limit of ' . $o->maxBlockDepth . ' at ' . $shown . '.');
                }
                $node = self::parseBlockHead($bm[1], trim($bm[2]), $shown);
                $stack[] = ['kind' => $bm[1], 'node' => $node, 'then' => [], 'else' => [], 'inElse' => false];
                continue;
            }
            if ($inner !== '' && $inner[0] === '#') {
                throw new MergeException('Unknown block ' . $shown . '. Allowed: #if, #unless, #each.');
            }
            if ($inner !== '' && $inner[0] === '>') {
                $key = trim(substr($inner, 1));
                if (preg_match(self::PARTIAL_KEY_RE, $key) !== 1) {
                    throw new MergeException('Invalid partial ' . $shown . ': expected a key such as {{> terms.standard}}.');
                }
                $add(['t' => 'partial', 'key' => $key]);
                continue;
            }
            $add(self::parseExpression($inner, $shown));
        }
        $tail = substr($src, $pos);
        if (str_contains($tail, '{{')) {
            throw new MergeException('Unbalanced braces: "{{" without a closing "}}".');
        }
        if ($tail !== '') {
            $add(['t' => 'text', 'v' => $tail]);
        }
        if (count($stack) > 1) {
            $open = $stack[count($stack) - 1]['kind'];
            throw new MergeException('The block {{#' . $open . '}} is never closed with {{/' . $open . '}}.');
        }

        return $stack[0]['then'];
    }

    /** @return array<string,mixed> */
    private static function parseBlockHead(string $kind, string $head, string $shown): array
    {
        if ($kind === 'each') {
            if (preg_match(self::PATH_RE, $head) !== 1 || $head[0] === '@') {
                throw new MergeException('Invalid ' . $shown . ': {{#each}} needs a path to a list.');
            }

            return ['t' => 'each', 'path' => $head, 'body' => []];
        }
        if (preg_match('/^([^\s=!]+)(?:\s*(==|!=)\s*"((?:[^"\\\\]|\\\\.)*)")?$/sD', $head, $m) !== 1 || preg_match(self::PATH_RE, $m[1]) !== 1) {
            throw new MergeException('Invalid ' . $shown . ': expected {{#' . $kind . ' path}} or {{#' . $kind . ' path == "text"}}.');
        }
        $op = $m[2] ?? null;

        return [
            't' => 'if', 'path' => $m[1], 'op' => $op,
            'lit' => isset($m[3]) ? preg_replace('/\\\\(.)/s', '$1', $m[3]) : null,
            'neg' => $kind === 'unless', 'then' => [], 'else' => [],
        ];
    }

    /** @return array<string,mixed> */
    private static function parseExpression(string $raw, string $shown): array
    {
        $segments = self::splitPipes($raw);
        $path = trim((string) array_shift($segments));
        if (preg_match(self::PATH_RE, $path) !== 1) {
            throw new MergeException('Invalid placeholder ' . $shown . ': expected a path such as client.name (letters, digits, _ - and dots only; no code or functions).');
        }
        $filters = [];
        foreach ($segments as $seg) {
            $seg = trim($seg);
            if (preg_match('/^([a-z]+)(?::(.*))?$/sD', $seg, $fm) !== 1) {
                throw new MergeException('Invalid filter in ' . $shown . '.');
            }
            $name = $fm[1];
            $arg = $fm[2] ?? null;
            if (!in_array($name, self::FILTERS, true)) {
                throw new MergeException('Unknown filter "' . $name . '" in ' . $shown . '. Allowed: ' . implode(', ', self::FILTERS) . '.');
            }
            switch ($name) {
                case 'default':
                case 'date':
                    if ($arg === null || preg_match('/^"((?:[^"\\\\]|\\\\.)*)"$/sD', trim($arg), $am) !== 1) {
                        throw new MergeException('The ' . $name . ' filter needs a quoted value, e.g. |' . $name . ':"' . ($name === 'date' ? 'Y-m-d' : 'n/a') . '" in ' . $shown . '.');
                    }
                    $val = preg_replace('/\\\\(.)/s', '$1', $am[1]);
                    if ($name === 'date' && preg_match(self::DATE_FORMAT_RE, (string) $val) !== 1) {
                        throw new MergeException('The date format in ' . $shown . ' may only use letters, digits, space and , . : / -.');
                    }
                    $filters[] = [$name, $val];
                    break;
                case 'truncate':
                    if ($arg === null || preg_match('/^\s*(\d{1,5})\s*$/D', $arg, $am) !== 1 || (int) $am[1] < 1) {
                        throw new MergeException('The truncate filter needs a length, e.g. |truncate:80 in ' . $shown . '.');
                    }
                    $filters[] = ['truncate', (int) $am[1]];
                    break;
                case 'number':
                    if ($arg === null || preg_match('/^\s*([0-6])\s*$/D', $arg, $am) !== 1) {
                        throw new MergeException('The number filter needs 0 to 6 decimals, e.g. |number:2 in ' . $shown . '.');
                    }
                    $filters[] = ['number', (int) $am[1]];
                    break;
                default:
                    if ($arg !== null) {
                        throw new MergeException('The ' . $name . ' filter takes no argument in ' . $shown . '.');
                    }
                    $filters[] = [$name, null];
            }
        }

        return ['t' => 'var', 'path' => $path, 'filters' => $filters];
    }

    /** @return list<string> */
    private static function splitPipes(string $s): array
    {
        $out = [];
        $cur = '';
        $inQuote = false;
        $len = strlen($s);
        for ($i = 0; $i < $len; $i++) {
            $c = $s[$i];
            if ($inQuote && $c === '\\' && $i + 1 < $len) {
                $cur .= $c . $s[++$i];
                continue;
            }
            if ($c === '"') {
                $inQuote = !$inQuote;
            }
            if ($c === '|' && !$inQuote) {
                $out[] = $cur;
                $cur = '';
                continue;
            }
            $cur .= $c;
        }
        $out[] = $cur;

        return $out;
    }

    /**
     * @param list<array<string,mixed>> $nodes
     * @return list<string>
     */
    private static function collect(array $nodes, string $what): array
    {
        $seen = [];
        $walk = static function (array $list) use (&$walk, &$seen, $what): void {
            foreach ($list as $n) {
                switch ($n['t']) {
                    case 'var':
                        if ($what === 'path') {
                            $seen[$n['path']] = true;
                        }
                        break;
                    case 'partial':
                        if ($what === 'partial') {
                            $seen[$n['key']] = true;
                        }
                        break;
                    case 'if':
                        if ($what === 'path') {
                            $seen[$n['path']] = true;
                        }
                        $walk($n['then']);
                        $walk($n['else']);
                        break;
                    case 'each':
                        if ($what === 'path') {
                            $seen[$n['path']] = true;
                        }
                        $walk($n['body']);
                        break;
                }
            }
        };
        $walk($nodes);

        return array_map('strval', array_keys($seen));
    }

    // -------------------------------------------------------------------------------------------------------- render

    /**
     * @param list<array<string,mixed>> $nodes
     * @param array<string,mixed> $root
     * @param list<array{value:mixed,path:string,index:int}> $scopes
     */
    private function emit(array $nodes, array $root, array $scopes, int $partialDepth): void
    {
        foreach ($nodes as $n) {
            if (++$this->steps > $this->o->maxSteps) {
                throw new MergeException('The template needs more than ' . $this->o->maxSteps . ' evaluation steps.');
            }
            switch ($n['t']) {
                case 'text':
                    $this->append($n['v']);
                    break;
                case 'var':
                    $this->append($this->evaluate($n, $root, $scopes));
                    break;
                case 'if':
                    [$found, $value] = $this->resolve($root, $scopes, $n['path']);
                    $truth = $found && self::present($value);
                    if ($n['op'] !== null) {
                        $equal = $found && self::stringify($value) === $n['lit'];
                        $truth = $n['op'] === '==' ? $equal : !$equal;
                    }
                    if ($n['neg']) {
                        $truth = !$truth;
                    }
                    $this->emit($truth ? $n['then'] : $n['else'], $root, $scopes, $partialDepth);
                    break;
                case 'each':
                    [$found, $value, $canon] = $this->resolve($root, $scopes, $n['path']);
                    if (!$found) {
                        $this->missing[$canon] = true;
                        break;
                    }
                    if (!is_array($value)) {
                        break;
                    }
                    if (count($value) > $this->o->maxIterations) {
                        throw new MergeException('The list "' . $canon . '" has more than ' . $this->o->maxIterations . ' items.');
                    }
                    $i = 0;
                    foreach ($value as $k => $item) {
                        $this->emit($n['body'], $root, [...$scopes, ['value' => $item, 'path' => $canon . '.' . $k, 'index' => $i++]], $partialDepth);
                    }
                    break;
                case 'partial':
                    if ($partialDepth + 1 > $this->o->maxPartialDepth) {
                        throw new MergeException('Partial "' . $n['key'] . '" is nested deeper than the limit of ' . $this->o->maxPartialDepth . ' (a loop?).');
                    }
                    if (!isset($this->o->partials[$n['key']])) {
                        throw new MergeException('Unknown partial "' . $n['key'] . '".');
                    }
                    $this->parsedPartials[$n['key']] ??= self::parse($this->o->partials[$n['key']], $this->o);
                    $this->emit($this->parsedPartials[$n['key']], $root, $scopes, $partialDepth + 1);
                    break;
            }
        }
    }

    /**
     * @param array<string,mixed> $n
     * @param array<string,mixed> $root
     * @param list<array{value:mixed,path:string,index:int}> $scopes
     */
    private function evaluate(array $n, array $root, array $scopes): string
    {
        [$found, $value, $canon] = $this->resolve($root, $scopes, $n['path']);
        $hasDefault = false;
        foreach ($n['filters'] as [$name, $arg]) {
            switch ($name) {
                case 'default':
                    $hasDefault = true;
                    if ($value === null || $value === '' || $value === []) {
                        $value = $arg;
                    }
                    break;
                case 'upper':
                    $value = mb_strtoupper(self::stringify($value));
                    break;
                case 'lower':
                    $value = mb_strtolower(self::stringify($value));
                    break;
                case 'trim':
                    $value = trim(self::stringify($value));
                    break;
                case 'truncate':
                    $s = self::stringify($value);
                    $len = (int) $arg;
                    $value = mb_strlen($s) > $len ? mb_substr($s, 0, max(0, $len - 1)) . "\u{2026}" : $s;
                    break;
                case 'number':
                    if (is_int($value) || is_float($value) || (is_string($value) && preg_match('/^-?\d{1,15}(?:\.\d+)?$/D', $value) === 1)) {
                        $value = number_format((float) $value, (int) $arg, '.', ',');
                    }
                    break;
                case 'date':
                    if (is_string($value) && preg_match(self::DATE_RE, $value) === 1) {
                        try {
                            $d = new \DateTimeImmutable($value, new \DateTimeZone('UTC'));
                            $value = $d->setTimezone(new \DateTimeZone('UTC'))->format((string) $arg);
                        } catch (\Exception) {
                            // an impossible date such as 2026-13-45 is left as written
                        }
                    }
                    break;
            }
        }
        $s = self::stringify($value);
        if (!$found && !$hasDefault) {
            $this->missing[$canon] = true;
            if ($this->o->missingMarker === null) {
                return '';
            }
            $s = str_replace('{path}', $canon, $this->o->missingMarker);
        }

        return $this->o->escapeHtml ? self::escape($s) : self::clean($s);
    }

    /**
     * @param array<string,mixed> $root
     * @param list<array{value:mixed,path:string,index:int}> $scopes
     * @return array{0:bool,1:mixed,2:string} found, value, canonical path
     */
    private function resolve(array $root, array $scopes, string $path): array
    {
        if ($path === '@index' || $path === '@number') {
            if ($scopes === []) {
                return [false, null, $path];
            }
            $i = $scopes[count($scopes) - 1]['index'];

            return [true, $path === '@index' ? $i : $i + 1, $path];
        }
        $segments = explode('.', $path);
        if ($segments[0] === 'this') {
            if ($scopes === []) {
                return [false, null, $path];
            }
            $scope = $scopes[count($scopes) - 1];
            $cur = $scope['value'];
            $canon = $scope['path'];
            array_shift($segments);
        } else {
            $cur = $root;
            $canon = '';
        }
        foreach ($segments as $i => $seg) {
            if (!is_array($cur) || !array_key_exists($seg, $cur)) {
                $rest = implode('.', array_slice($segments, $i));

                return [false, null, $canon === '' ? $rest : $canon . '.' . $rest];
            }
            $canon .= ($canon === '' ? '' : '.') . $seg;
            $cur = $cur[$seg];
        }
        if ($cur === null || !(is_scalar($cur) || is_array($cur))) {
            return [false, null, $canon];
        }

        return [true, $cur, $canon];
    }

    private function append(string $s): void
    {
        $this->outLen += strlen($s);
        if ($this->outLen > $this->o->maxOutputBytes) {
            throw new MergeException('The rendered document is larger than ' . $this->o->maxOutputBytes . ' bytes.');
        }
        $this->out[] = $s;
    }

    private static function present(mixed $v): bool
    {
        return !($v === null || $v === false || $v === '' || $v === []);
    }

    private static function stringify(mixed $v): string
    {
        if ($v === null) {
            return '';
        }
        if (is_bool($v)) {
            return $v ? 'Yes' : 'No';
        }
        if (is_scalar($v)) {
            return (string) $v;
        }
        if (is_array($v)) {
            $j = json_encode($v, self::JSON_FLAGS);

            return $j === false ? '' : $j;
        }

        return '';
    }

    /** Text with invalid UTF-8 replaced and control characters (except tab, newline, carriage return) removed. */
    private static function clean(string $s): string
    {
        $s = mb_scrub($s, 'UTF-8');

        return (string) preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $s);
    }

    private static function escape(string $s): string
    {
        return htmlspecialchars(self::clean($s), ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8');
    }

    private static function clip(string $s): string
    {
        return mb_strlen($s) > 40 ? mb_substr($s, 0, 39) . "\u{2026}" : $s;
    }
}
