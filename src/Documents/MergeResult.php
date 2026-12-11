<?php

declare(strict_types=1);

namespace RivetCore\Documents;

/**
 * The outcome of {@see Merge::render()}: the text and the data paths the template asked for that the context did not have.
 *
 * @api
 */
final readonly class MergeResult
{
    /** @param list<string> $missing distinct unresolved value paths in first-use order, e.g. "client.name" or "quote.lines.1.price" */
    public function __construct(
        public string $output,
        public array $missing = [],
    ) {
    }

    /** True when every value the template asked for was found (a `|default:"x"` fallback counts as found). */
    public function isComplete(): bool
    {
        return $this->missing === [];
    }
}
