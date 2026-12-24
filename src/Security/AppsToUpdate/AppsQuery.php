<?php

declare(strict_types=1);

namespace RivetCore\Security\AppsToUpdate;

/**
 * What a read of the "apps to update" list asks for. Server-side paging, sorting and filtering; every value is bounded in the constructor.
 *
 * @api
 */
final class AppsQuery
{
    public const SORTS = ['severity', 'computers', 'cves', 'score', 'name'];
    public const SEVERITIES = ['low', 'medium', 'high', 'critical'];
    public const MAX_LIMIT = 100;

    public readonly string $sort;
    public readonly bool $desc;
    public readonly int $limit;
    public readonly int $offset;
    public readonly ?string $minSeverity;
    public readonly string $search;

    /**
     * @param ?int $clientId one client, or null for every client the caller may see
     * @param ?string $minSeverity `low`, `medium`, `high` or `critical`: apps whose worst (evaluated, known) severity is at least that
     * @param ?bool $fix true: a fix is known or partly known; false: none is; null: both
     */
    public function __construct(
        public readonly ?int $clientId = null,
        ?string $minSeverity = null,
        public readonly ?bool $fix = null,
        string $search = '',
        string $sort = 'severity',
        ?bool $desc = null,
        int $limit = 50,
        int $offset = 0,
    ) {
        $this->minSeverity = $minSeverity !== null && in_array($minSeverity, self::SEVERITIES, true) ? $minSeverity : null;
        $this->search = mb_substr(trim($search), 0, 100);
        $this->sort = in_array($sort, self::SORTS, true) ? $sort : 'severity';
        $this->desc = $desc ?? $this->sort !== 'name';
        $this->limit = max(1, min(self::MAX_LIMIT, $limit));
        $this->offset = max(0, min(1_000_000, $offset));
    }
}
