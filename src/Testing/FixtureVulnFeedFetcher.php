<?php

declare(strict_types=1);

namespace RivetCore\Testing;

use RivetCore\Rmm\Vuln\Feed\FeedResponse;
use RivetCore\Rmm\Vuln\Feed\VulnFeedFetcherInterface;

/**
 * A feed fetcher that never touches the network: it serves registered fixtures and records every request (URL and the ETag sent), so a test can assert what would
 * have left the server. A URL with no fixture answers 404. Fixtures are copied to a temporary file per fetch because the caller deletes what it receives.
 *
 * @api
 */
final class FixtureVulnFeedFetcher implements VulnFeedFetcherInterface
{
    /** @var array<string,array{body:string,etag:?string}> */
    private array $fixtures = [];
    /** @var array<string,list<FeedResponse>> scripted answers, consumed first */
    private array $scripted = [];
    /** @var list<array{url:string,etag:?string}> */
    public array $requests = [];

    public function serve(string $url, string $body, ?string $etag = null): self
    {
        $this->fixtures[$url] = ['body' => $body, 'etag' => $etag];

        return $this;
    }

    /** Make the next fetch of $url answer $response (for 429, 503 and failure cases). */
    public function script(string $url, FeedResponse $response): self
    {
        $this->scripted[$url][] = $response;

        return $this;
    }

    public function fetch(string $url, ?string $etag = null): FeedResponse
    {
        $this->requests[] = ['url' => $url, 'etag' => $etag];
        if (isset($this->scripted[$url]) && $this->scripted[$url] !== []) {
            return array_shift($this->scripted[$url]);
        }
        $f = $this->fixtures[$url] ?? null;
        if ($f === null) {
            return new FeedResponse(404, error: 'http_404');
        }
        if ($etag !== null && $f['etag'] !== null && $etag === $f['etag']) {
            return new FeedResponse(304);
        }
        $path = (string) tempnam(sys_get_temp_dir(), 'vulnfixture');
        file_put_contents($path, $f['body']);

        return new FeedResponse(200, $f['etag'], $path);
    }
}
