<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln\Feed;

/**
 * The answer to one feed request. A 200 carries `path`, a temporary file the caller reads and deletes (feeds are too big to hold in memory); a 304 means
 * "unchanged since the ETag you sent"; 429 and 503 may carry `retryAfter` seconds.
 *
 * @api
 */
final class FeedResponse
{
    public function __construct(public readonly int $status, public readonly ?string $etag = null, public readonly ?string $path = null, public readonly ?int $retryAfter = null, public readonly string $error = '')
    {
    }
}
