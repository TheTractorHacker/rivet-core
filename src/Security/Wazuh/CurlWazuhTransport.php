<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Webhooks\UrlPolicy;
use RivetCore\Webhooks\WebhookDispatcher;

/**
 * The real {@see WazuhTransport}: https only, the URL is vetted by {@see UrlPolicy} (SSRF guard; an internal manager needs its network listed in the connection's
 * `allowed_networks`, which extends an injected policy for that request only; loopback, link-local and cloud-metadata addresses are never allowed), the connection is pinned to the vetted addresses (no DNS rebinding; the vetted host text, without a trailing dot, is what curl connects to, and the address that was really connected to is checked afterwards), environment proxies are never used, TLS peer and host verification are on, a pinned CA
 * (`caPem`) replaces the system store for that call, redirects are never followed and the answer is capped at 8 MiB. There is no way to turn
 * verification off. Error messages never include the URL's query, headers or body.
 *
 * @api
 */
final class CurlWazuhTransport implements WazuhTransport
{
    private const MAX_BYTES = 8_388_608;

    public function __construct(private readonly ?UrlPolicy $policy = null, private readonly int $timeoutSeconds = 20)
    {
    }

    public function send(WazuhRequest $request): WazuhResponse
    {
        if (!function_exists('curl_init')) {
            throw new WazuhException('The PHP curl extension is required.', WazuhException::UNREACHABLE);
        }
        // the connection's own allowed_networks (super-admin only) extends whatever policy was injected; never-allowed ranges stay refused
        $policy = ($this->policy ?? new UrlPolicy(false))->withAllowedNetworks($request->allowedNetworks);
        $target = $policy->vet($request->url, false);
        if ($target === null) {
            throw new WazuhException('The Wazuh address is not allowed (https is required and the host must resolve to a permitted address).', WazuhException::REFUSED);
        }
        // the request goes to the vetted host text (a trailing dot removed), so the pin below is the name curl looks up
        $ch = curl_init(WebhookDispatcher::pinnedUrl($request->url, $target));
        if ($ch === false) {
            throw new WazuhException('Could not start the request.', WazuhException::UNREACHABLE);
        }
        $headers = [];
        foreach ($request->headers() as $k => $v) {
            if (preg_match('/[\r\n\0]/', $k . $v) === 1) {
                throw new WazuhException('Bad request header.', WazuhException::PROTOCOL);
            }
            $headers[] = $k . ': ' . $v;
        }
        $buf = '';
        $tooBig = false;
        $opts = [
            CURLOPT_CUSTOMREQUEST => $request->method,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_TIMEOUT_MS => $request->timeoutMs !== null ? max(100, min($request->timeoutMs, $this->timeoutSeconds * 1000)) : $this->timeoutSeconds * 1000,
            CURLOPT_CONNECTTIMEOUT_MS => $request->timeoutMs !== null ? max(100, min($request->timeoutMs, 8000)) : 8000,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_PROXY => '',   // an environment proxy would see the passwords and decide where the connection goes
            CURLOPT_NOPROXY => '*',
            CURLOPT_RESOLVE => [$target['host'] . ':' . $target['port'] . ':' . implode(',', $target['ips'])],
            CURLOPT_WRITEFUNCTION => static function ($c, string $chunk) use (&$buf, &$tooBig): int {
                if (strlen($buf) + strlen($chunk) > self::MAX_BYTES) {
                    $tooBig = true;

                    return 0;
                }
                $buf .= $chunk;

                return strlen($chunk);
            },
        ];
        if ($request->body !== null) {
            $opts[CURLOPT_POSTFIELDS] = $request->body;
        }
        if ($request->caPem !== null && $request->caPem !== '') {
            if (!defined('CURLOPT_CAINFO_BLOB')) {
                throw new WazuhException('A pinned CA needs PHP 8.2+ with curl 7.77+.', WazuhException::TLS);
            }
            $opts[CURLOPT_CAINFO_BLOB] = $request->caPem;
        }
        curl_setopt_array($ch, $opts);
        $ok = curl_exec($ch);
        $errno = curl_errno($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $connectedTo = curl_getinfo($ch, CURLINFO_PRIMARY_IP);
        unset($ch);
        if ($tooBig) {
            throw new WazuhException('The Wazuh answer is too large.', WazuhException::PROTOCOL);
        }
        if ($ok === false || $errno !== 0) {
            // curl error numbers: 35 SSL connect, 51 peer verification, 58 local cert, 60 untrusted CA, 77 CA file, 83 issuer check, 90 pinned key
            $tls = [35, 51, 58, 60, 77, 83, 90];
            if ($errno === 28) {
                throw new WazuhException('The Wazuh server did not answer in time.', WazuhException::TIMEOUT);   // CURLE_OPERATION_TIMEDOUT
            }
            throw new WazuhException(in_array($errno, $tls, true) ? 'TLS verification failed: the certificate is not trusted or does not match the host.' : 'The Wazuh server could not be reached.', in_array($errno, $tls, true) ? WazuhException::TLS : WazuhException::UNREACHABLE);
        }

        if (!UrlPolicy::connectedToVetted($connectedTo, $target)) {
            // the answer came from an address that was not vetted: it is discarded, whatever it said
            throw new WazuhException('The connection went to an address that was not vetted.', WazuhException::REFUSED);
        }

        return new WazuhResponse($status, $buf);
    }
}
