<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln\Feed;

use RivetCore\Rmm\Support\Sql;
use RivetCore\Rmm\Vuln\VulnStore;

/**
 * The nightly online sync: OSV archives only for the ecosystems the fleet actually uses, plus the KEV catalogue. One conditional GET per scope (ETag), never a per
 * package query, so nothing about a device, a package or a count leaves the server. A failing scope is recorded and skipped; a 429 or 503 stops the run. Cached data is
 * never deleted by a failure.
 *
 * @internal
 */
final class FeedSync
{
    public function __construct(private readonly Sql $sql, private readonly VulnStore $store, private readonly FeedLoader $loader, private readonly VulnFeedFetcherInterface $fetcher)
    {
    }

    /** @return list<string> the OSV ecosystems the active devices' operating systems map to */
    public function ecosystemsInUse(): array
    {
        $out = [];
        foreach ($this->sql->all("SELECT DISTINCT os_version FROM endpoint_agent_devices WHERE os_version <> '' AND retired_at IS NULL AND revoked_at IS NULL AND os = 'linux'") as $r) {
            foreach (FeedUrls::ecosystemsFor((string) $r['os_version']) as $e) {
                $out[$e] = $e;
            }
        }
        ksort($out);

        return array_values($out);
    }

    /**
     * @return array{fetched:int,not_modified:int,changed:int,errors:list<string>,stopped:?string}
     */
    public function run(int $budgetS): array
    {
        $deadline = microtime(true) + max(1, $budgetS);
        $timeUp = static fn (): bool => microtime(true) >= $deadline;
        $out = ['fetched' => 0, 'not_modified' => 0, 'changed' => 0, 'errors' => [], 'stopped' => null];
        $scopes = [];
        foreach ($this->ecosystemsInUse() as $e) {
            $scopes[] = ['osv', $e, FeedUrls::osv($e)];
        }
        $scopes[] = ['kev', 'catalog', FeedUrls::KEV];
        foreach ($scopes as [$source, $scope, $url]) {
            if ($timeUp()) {
                $out['stopped'] = 'budget';
                break;
            }
            $state = $this->store->state($source, $scope);
            $cursor = is_string($state['cursor_json'] ?? null) ? json_decode($state['cursor_json'], true) : null;
            $etag = isset($state['etag']) && is_string($state['etag']) && $state['etag'] !== '' ? $state['etag'] : null;
            $this->store->recordAttempt($source, $scope, null);
            try {
                $resp = $this->fetcher->fetch($url, $etag);
            } catch (\Throwable $e) {
                $resp = new FeedResponse(0, error: 'fetcher: ' . get_class($e));
            }
            if ($resp->status === 304) {
                ++$out['not_modified'];
                $this->store->recordSuccess($source, $scope, $etag, (int) ($state['advisory_count'] ?? 0));
                continue;
            }
            if ($resp->status === 429 || $resp->status === 503) {
                $this->store->recordAttempt($source, $scope, 'http_' . $resp->status . ($resp->retryAfter !== null ? ' retry-after ' . $resp->retryAfter : ''));
                $out['errors'][] = "$source:$scope http_{$resp->status}";
                $out['stopped'] = 'rate_limited';
                break;
            }
            if ($resp->status !== 200 || $resp->path === null) {
                $msg = $resp->error !== '' ? $resp->error : 'http_' . $resp->status;
                $this->store->recordAttempt($source, $scope, $msg);
                $out['errors'][] = "$source:$scope $msg";
                continue;
            }
            ++$out['fetched'];
            try {
                if ($source === 'kev') {
                    $n = $this->loader->loadKev((string) file_get_contents($resp->path));
                    $this->store->recordSuccess($source, $scope, $resp->etag, $n);
                } else {
                    $start = is_array($cursor) && ($cursor['etag'] ?? null) === $resp->etag ? (int) ($cursor['index'] ?? 0) : 0;
                    $r = $this->loader->loadOsvArchive($resp->path, $start, $timeUp);
                    $out['changed'] += $r['changed'];
                    if ($r['done']) {
                        $this->store->recordSuccess($source, $scope, $resp->etag, (int) $this->sql->val('SELECT COUNT(DISTINCT advisory_id) FROM rmm_vuln_affected WHERE ecosystem = ?', [$scope]));
                        $this->sql->run('UPDATE rmm_vuln_feed_state SET cursor_json = NULL WHERE source = ? AND scope = ?', [$source, $scope]);
                    } else {
                        $this->sql->run('UPDATE rmm_vuln_feed_state SET cursor_json = ?, etag = NULL WHERE source = ? AND scope = ?', [json_encode(['etag' => $resp->etag, 'index' => $r['next']]), $source, $scope]);
                        $out['stopped'] = 'budget';
                    }
                }
            } catch (\Throwable $e) {
                $this->store->recordAttempt($source, $scope, 'load_failed: ' . get_class($e));
                $out['errors'][] = "$source:$scope load_failed";
            } finally {
                @unlink($resp->path);
            }
        }
        if ($out['changed'] > 0 || $out['fetched'] > 0) {
            $this->store->refreshExploited();
            if ($out['changed'] > 0) {
                $this->store->bumpGeneration();
            }
        }

        return $out;
    }
}
