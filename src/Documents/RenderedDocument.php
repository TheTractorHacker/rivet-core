<?php

declare(strict_types=1);

namespace RivetCore\Documents;

/**
 * A merged document plus the facts needed to prove later what it was made from.
 *
 * @api
 */
final readonly class RenderedDocument
{
    /**
     * @param list<string> $missing paths the template asked for that the context did not have (see {@see MergeResult})
     * @param list<string> $missingRequired paths the template's `required_fields` demand that are missing or empty
     * @param list<array{key:string,version_id:int,version_no:int,content_hash:string}> $partials the reusable sections used, with their versions
     */
    public function __construct(
        public string $output,
        public array $missing,
        public array $missingRequired,
        public int $templateId,
        public int $versionId,
        public int $versionNo,
        public string $contentHash,
        public array $partials,
    ) {
    }

    /** True when nothing the template needed was missing; callers decide whether an incomplete document may be issued. */
    public function isComplete(): bool
    {
        return $this->missing === [] && $this->missingRequired === [];
    }
}
