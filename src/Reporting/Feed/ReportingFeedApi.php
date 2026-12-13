<?php

declare(strict_types=1);

namespace RivetCore\Reporting\Feed;

use RivetCore\Reporting\ReportingCatalog;
use RivetCore\Rmm\Http\ApiError;
use RivetCore\Rmm\Http\RmmRequest;
use RivetCore\Rmm\Http\RmmResponse;

/**
 * The HTTP handler of the reporting feed (#91 phase 3), `GET /reporting/v1/{view}` with `Authorization: Bearer rvrt_...`. The edition builds the neutral
 * {@see RmmRequest} (endpoint `reporting_feed`, the view name as the first path segment) and sends the {@see RmmResponse}.
 *
 *  - no path segment: the views this token may read, with their columns (discovery);
 *  - `{view}`: rows as JSON (`Accept: application/json`, the default) or CSV (`Accept: text/csv`); `next_cursor` (JSON) / `X-Next-Cursor` (CSV) when there are more;
 *    `ETag` and `If-None-Match` (304) on every page.
 *
 * Off unless the edition passes `$enabled` returning true (503 `module_disabled` otherwise); TLS required (426) unless `$allowInsecureHttp` (loopback tests); GET only (405).
 * Errors are {"error","code","server_time"}. The token's per-minute budget and a per-address failed-auth budget go through `$rateLimit(bucket, limit, windowSeconds)`: the buckets are
 * "reporting_feed:<token_id>" and "reporting_authfail:<sha1 of address>".
 *
 * @api
 */
final class ReportingFeedApi
{
    public const AUTH_FAIL_BUDGET = [20, 60];

    /** @var \Closure(string,int,int):bool */
    private \Closure $rateLimit;
    /** @var \Closure():bool */
    private \Closure $enabled;

    /**
     * @param \Closure(string,int,int):bool $rateLimit
     * @param (\Closure():bool)|null $enabled null = the feed is off
     */
    public function __construct(
        private readonly ReportingTokens $tokens,
        private readonly ReportingFeed $feed,
        \Closure $rateLimit,
        ?\Closure $enabled = null,
        private readonly bool $allowInsecureHttp = false,
    ) {
        $this->rateLimit = $rateLimit;
        $this->enabled = $enabled ?? static fn (): bool => false;
    }

    public function handle(RmmRequest $req): RmmResponse
    {
        try {
            if (!($this->enabled)()) {
                return $this->error(new ApiError(503, 'module_disabled', 'The reporting feed is disabled on this server.', ['Retry-After' => '300']));
            }
            if (!$this->allowInsecureHttp && !$req->secureTransport) {
                throw new ApiError(426, 'tls_required', 'TLS is required.');
            }
            if ($req->endpoint !== 'reporting_feed') {
                throw new ApiError(404, 'not_found', 'Not found.');
            }
            if (strtoupper($req->method) !== 'GET') {
                throw new ApiError(405, 'method_not_allowed', 'Use GET.', ['Allow' => 'GET']);
            }
            $p = $this->authenticate($req);
            if (count($req->pathSegments) > 1) {
                throw new ApiError(404, 'not_found', 'Not found.');
            }
            if ($req->pathSegments === []) {
                return $this->json(200, ['views' => $this->discovery($p)]);
            }
            $page = $this->feed->page($p, $req->pathSegments[0], $req->query);
            try {
                if ($this->tokens->recordUse($p->tokenId, $page['row_count'])) {
                    $this->tokens->auditFirstRead($p, $page['view']);
                }
            } catch (\Throwable $e) {
                error_log('reporting feed usage not recorded: ' . get_class($e));   // never fails the read
            }

            return str_contains(strtolower((string) $req->header('accept')), 'text/csv') && !str_contains(strtolower((string) $req->header('accept')), 'application/json')
                ? $this->csv($req, $page) : $this->jsonPage($req, $page);
        } catch (ApiError $e) {
            return $this->error($e);
        } catch (\Throwable $e) {
            error_log('reporting feed: ' . get_class($e));

            return $this->error(new ApiError(500, 'internal', 'Internal error.'));
        }
    }

    private function authenticate(RmmRequest $req): ReportingPrincipal
    {
        try {
            $p = $this->tokens->authenticate($req->header('authorization'));
        } catch (ApiError $e) {
            [$limit, $window] = self::AUTH_FAIL_BUDGET;
            if (!($this->rateLimit)('reporting_authfail:' . sha1($req->clientIp), $limit, $window)) {
                throw new ApiError(429, 'rate_limited', 'Too many requests.', ['Retry-After' => (string) $window]);
            }
            throw $e;
        }
        if (!($this->rateLimit)('reporting_feed:' . $p->tokenId, $p->ratePerMin, 60)) {
            throw new ApiError(429, 'rate_limited', 'Too many requests.', ['Retry-After' => '60']);
        }

        return $p;
    }

    /** @return list<array<string,mixed>> */
    private function discovery(ReportingPrincipal $p): array
    {
        $out = [];
        foreach (ReportingCatalog::views() as $v) {
            if ($p->mayRead($v->name)) {
                $out[] = ['view' => $v->name, 'grain' => $v->grain, 'client_scoped' => $v->clientScoped, 'time_column' => ReportingFeed::TIME_COLUMNS[$v->name] ?? null,
                    'columns' => array_map(static fn (array $c): array => ['name' => $c[0], 'type' => $c[1]], $v->columns)];
            }
        }

        return $out;
    }

    /** @param array{view:string,columns:list<string>,rows:list<array<string,mixed>>,next_cursor:?string,row_count:int} $page */
    private function jsonPage(RmmRequest $req, array $page): RmmResponse
    {
        $body = (string) json_encode($page + ['server_time' => gmdate('Y-m-d\TH:i:s\Z')], RmmResponse::JSON_FLAGS);

        return $this->conditional($req, $body, 'application/json', []);
    }

    /** @param array{view:string,columns:list<string>,rows:list<array<string,mixed>>,next_cursor:?string,row_count:int} $page */
    private function csv(RmmRequest $req, array $page): RmmResponse
    {
        $h = fopen('php://memory', 'w+');
        fputcsv($h, $page['columns'], ',', '"', '');
        foreach ($page['rows'] as $row) {
            // A text cell that a spreadsheet would run as a formula is neutralised (software and host names are not ours to trust).
            fputcsv($h, array_map(static fn (mixed $v): mixed => is_string($v) && $v !== '' && strpbrk($v[0], "=+-@\t\r") !== false ? "'" . $v : $v, array_values($row)), ',', '"', '');
        }
        rewind($h);
        $body = (string) stream_get_contents($h);
        fclose($h);

        return $this->conditional($req, $body, 'text/csv; charset=utf-8', $page['next_cursor'] !== null ? ['X-Next-Cursor' => $page['next_cursor']] : []);
    }

    /** @param array<string,string> $extra */
    private function conditional(RmmRequest $req, string $body, string $type, array $extra): RmmResponse
    {
        // server_time changes every second, so the validator is the rows' own digest, not the whole body.
        $etag = '"' . substr(hash('sha256', preg_replace('/"server_time":"[^"]*"\}$/D', '', $body) ?? $body), 0, 32) . '"';
        $headers = ['Content-Type' => $type, 'Cache-Control' => 'private, no-cache', 'ETag' => $etag, 'Vary' => 'Authorization, Accept'] + $extra;
        $inm = $req->header('if-none-match');
        if ($inm !== null && trim($inm) === $etag) {
            return new RmmResponse(304, ['ETag' => $etag, 'Cache-Control' => 'private, no-cache'], null);
        }

        return new RmmResponse(200, $headers, $body);
    }

    /**
     * @param array<mixed> $data
     * @param array<string,string> $headers
     */
    private function json(int $status, array $data, array $headers = []): RmmResponse
    {
        return RmmResponse::json($status, $data + ['server_time' => gmdate('Y-m-d\TH:i:s\Z')], $headers);
    }

    private function error(ApiError $e): RmmResponse
    {
        return $this->json($e->http, ['error' => $e->getMessage(), 'code' => $e->errCode] + $e->extra, $e->headers);
    }
}
