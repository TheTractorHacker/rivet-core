<?php

declare(strict_types=1);

namespace RivetCore\Documents;

/**
 * How {@see Merge} renders and where it stops. Every limit is finite; there is no "unlimited" value.
 *
 * Defaults are sized for business documents (a statement of work, a network design), not webhook bodies:
 * template 256 KB, output 2 MB, 2000 tags per source, 50,000 evaluation steps, partials nested 5 deep, blocks nested 10
 * deep, 500 iterations per each-block.
 *
 * @api
 */
final readonly class MergeOptions
{
    public const MAX_PARTIAL_DEPTH_CEILING = 10;

    /**
     * @param bool $escapeHtml escape every merged VALUE for HTML text and attribute context (default on). Template text is
     *        the author's and is never escaped. Turn off only for plain-text output.
     * @param array<string,string> $partials reusable sections by key, used by `{{> key}}`; a template cannot read anything else
     * @param string|null $missingMarker text inserted for an unresolved value, `{path}` is replaced by the path; null inserts nothing.
     *        The unresolved paths are reported in {@see MergeResult::$missing} either way.
     */
    public function __construct(
        public bool $escapeHtml = true,
        public array $partials = [],
        public ?string $missingMarker = null,
        public int $maxTemplateBytes = 262144,
        public int $maxOutputBytes = 2097152,
        public int $maxTags = 2000,
        public int $maxSteps = 50000,
        public int $maxPartialDepth = 5,
        public int $maxBlockDepth = 10,
        public int $maxIterations = 500,
    ) {
        foreach (['maxTemplateBytes' => $maxTemplateBytes, 'maxOutputBytes' => $maxOutputBytes, 'maxTags' => $maxTags, 'maxSteps' => $maxSteps, 'maxBlockDepth' => $maxBlockDepth, 'maxIterations' => $maxIterations] as $name => $v) {
            if ($v < 1) {
                throw new \InvalidArgumentException($name . ' must be at least 1.');
            }
        }
        if ($maxPartialDepth < 0 || $maxPartialDepth > self::MAX_PARTIAL_DEPTH_CEILING) {
            throw new \InvalidArgumentException('maxPartialDepth must be between 0 and ' . self::MAX_PARTIAL_DEPTH_CEILING . '.');
        }
        foreach ($partials as $key => $source) {
            if (preg_match(Merge::PARTIAL_KEY_RE, (string) $key) !== 1) {
                throw new \InvalidArgumentException('Partial keys must be letters, digits, dot, dash or underscore.');
            }
        }
    }
}
