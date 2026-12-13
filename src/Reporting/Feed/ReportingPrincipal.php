<?php

declare(strict_types=1);

namespace RivetCore\Reporting\Feed;

/**
 * What an authenticated reporting token may read: the client ids (null = every client), the views (never empty), and its rate budget.
 *
 * @api
 */
final class ReportingPrincipal
{
    /**
     * @param list<int>|null $clients null = all clients
     * @param list<string> $views allowed reporting view names
     */
    public function __construct(
        public readonly int $tokenId,
        public readonly string $label,
        public readonly ?array $clients,
        public readonly array $views,
        public readonly int $ratePerMin,
    ) {
    }

    public function mayRead(string $view): bool
    {
        return in_array($view, $this->views, true);
    }
}
