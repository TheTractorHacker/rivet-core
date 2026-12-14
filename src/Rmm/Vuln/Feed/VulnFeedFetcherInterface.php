<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln\Feed;

/**
 * How Core downloads a public advisory file. The default is {@see CurlVulnFeedFetcher}; tests use the fixture fetcher of `RivetCore\Testing`, and an edition behind a
 * proxy supplies its own. An implementation sends nothing about the installation: the URL (one of {@see FeedUrls}) and an optional If-None-Match header are the whole request.
 *
 * @api
 */
interface VulnFeedFetcherInterface
{
    /**
     * @param string $url an https URL on an allow-listed host ({@see FeedUrls::allowed()})
     * @param ?string $etag the ETag of the copy Core already has, sent as If-None-Match
     */
    public function fetch(string $url, ?string $etag = null): FeedResponse;
}
