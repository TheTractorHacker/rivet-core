<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln\Feed;

use RivetCore\Webhooks\UrlPolicy;

/**
 * The real downloader: HTTPS to an allow-listed host only ({@see FeedUrls::allowed()}), the address vetted by {@see UrlPolicy} and pinned for the connection (no DNS
 * rebinding), no redirects, a size cap, a timeout, a conditional request when an ETag is known. It sends no cookies, no identifiers and a fixed User-Agent.
 *
 * Never constructed by a test: the suite uses the fixture fetcher (a guard test fails if this class is reachable from the test bootstrap).
 *
 * @api
 */
final class CurlVulnFeedFetcher implements VulnFeedFetcherInterface
{
    public function __construct(private readonly ?string $tempDir = null, private readonly int $timeoutS = 120, private readonly ?UrlPolicy $policy = null)
    {
    }

    public function fetch(string $url, ?string $etag = null): FeedResponse
    {
        if (!FeedUrls::allowed($url)) {
            return new FeedResponse(0, error: 'url_not_allowed');
        }
        if (!function_exists('curl_init')) {
            return new FeedResponse(0, error: 'curl_missing');
        }
        $vet = ($this->policy ?? new UrlPolicy())->vet($url, false);
        if ($vet === null) {
            return new FeedResponse(0, error: 'address_refused');
        }
        $path = tempnam($this->tempDir ?? sys_get_temp_dir(), 'vulnfeed');
        if ($path === false) {
            return new FeedResponse(0, error: 'no_temp_file');
        }
        $fh = fopen($path, 'wb');
        if ($fh === false) {
            return new FeedResponse(0, error: 'no_temp_file');
        }
        $headers = [];
        $written = 0;
        $ch = curl_init($url);
        $opts = [
            CURLOPT_RETURNTRANSFER => false, CURLOPT_FOLLOWLOCATION => false, CURLOPT_TIMEOUT => $this->timeoutS, CURLOPT_CONNECTTIMEOUT => 15,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_USERAGENT => 'RivetCore-vuln-feed', CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_RESOLVE => [$vet['host'] . ':443:' . implode(',', $vet['ips'])],
            CURLOPT_HTTPHEADER => $etag !== null && $etag !== '' && preg_match('/^[\x20-\x7e]{1,200}$/D', $etag) === 1 ? ['If-None-Match: ' . $etag] : [],
            CURLOPT_HEADERFUNCTION => static function ($c, string $line) use (&$headers): int {
                $kv = explode(':', $line, 2);
                if (count($kv) === 2) {
                    $headers[strtolower(trim($kv[0]))] = trim($kv[1]);
                }

                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function ($c, string $chunk) use ($fh, &$written): int {
                $written += strlen($chunk);
                if ($written > FeedUrls::MAX_BYTES) {
                    return 0;   // abort: the response is bigger than any real feed
                }

                return (int) fwrite($fh, $chunk);
            },
        ];
        curl_setopt_array($ch, $opts);
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = $ok === false ? (string) curl_error($ch) : '';
        curl_close($ch);
        fclose($fh);
        if ($status !== 200) {
            @unlink($path);
            $ra = isset($headers['retry-after']) && ctype_digit($headers['retry-after']) ? (int) $headers['retry-after'] : null;

            return new FeedResponse($status, retryAfter: $ra, error: $err !== '' ? mb_substr($err, 0, 200) : ($status === 304 ? '' : 'http_' . $status));
        }

        $tag = $headers['etag'] ?? null;   // stored in a varchar(200): an oversized or odd validator is dropped (the next run just downloads again)
        $tag = is_string($tag) && preg_match('/^[\x20-\x7e]{1,200}$/D', $tag) === 1 ? $tag : null;

        return new FeedResponse(200, $tag, $path);
    }
}
