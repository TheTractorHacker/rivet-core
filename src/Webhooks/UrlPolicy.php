<?php

declare(strict_types=1);

namespace RivetCore\Webhooks;

/**
 * Vets a webhook endpoint URL (SSRF guard) and returns the vetted target so the caller can PIN the connection to
 * the addresses that were checked (CURLOPT_RESOLVE), which stops DNS rebinding between check and connect.
 *
 * Accepted: http/https, no userinfo, no backslash / control characters / whitespace, a host made only of DNS label characters
 * (letters, digits, hyphen, underscore, dots; an internationalised name must be given as xn-- punycode) and a host that resolves ONLY to
 * public addresses. Rejected addresses: loopback, private (10/8, 172.16/12, 192.168/16, fc00::/7), link-local
 * (169.254/16 incl. cloud metadata 169.254.169.254, fe80::/10), reserved/unspecified, CGNAT 100.64/10, and IPv4 embedded
 * in IPv4-mapped / NAT64 IPv6 forms when the embedded address is itself not public. Also rejected: documentation, benchmarking
 * (198.18/15), IETF-protocol (192.0.0/24) and multicast ranges, and the IPv6 tunnelling forms 6to4 (2002::/16), Teredo
 * (2001::/32) and local-use NAT64 (64:ff9b:1::/48), whose embedded IPv4 cannot be trusted.
 *
 * $allowedNetworks (list of CIDR strings or bare addresses, see NetworkList::parse) lets a private/reserved address
 * through ONLY when it lies inside one of those networks, so webhooks can reach the server's own LAN and nothing else.
 * Loopback, unspecified (0/8, ::), link-local (169.254/16 incl. cloud metadata, fe80::/10), multicast, broadcast/reserved
 * (240/4) and their IPv4-mapped/compatible/NAT64 forms are NEVER allowed, even if listed. Every address a host resolves
 * to must pass. Public addresses need no listing.
 *
 * $allowPrivate=true skips ONLY the address-range test (for editions that deliberately call internal endpoints);
 * the URL shape rules and the pinned target still apply.
 *
 * @api
 */
final class UrlPolicy
{
    /** @var \Closure(string):list<string> */
    private \Closure $resolver;

    /** @var list<string> */
    private array $allowedNetworks;

    /**
     * @param (\Closure(string):list<string>)|null $resolver host name -> IP address strings; defaults to DNS (A + AAAA, then gethostbyname)
     * @param list<string> $allowedNetworks CIDRs (IPv4/IPv6; a bare address means /32 or /128) of internal networks that may be reached
     */
    public function __construct(private bool $allowPrivate = false, ?\Closure $resolver = null, array $allowedNetworks = [])
    {
        $this->allowedNetworks = array_map('strval', $allowedNetworks);
        foreach ($this->allowedNetworks as $i => $net) {
            if (!str_contains($net, '/') && filter_var($net, FILTER_VALIDATE_IP) !== false) {
                $this->allowedNetworks[$i] = $net . (str_contains($net, ':') ? '/128' : '/32');
            }
        }
        $this->resolver = $resolver ?? self::dnsResolver(...);
    }

    /**
     * A copy of this policy that also lets the given internal networks through (the union with the networks it already has). Everything else is kept:
     * the resolver, allowPrivate, and the never-allowed ranges (loopback, link-local, cloud metadata, ...) which stay refused even when listed.
     * Used by {@see \RivetCore\Security\Wazuh\CurlWazuhTransport} so a connection's own `allowed_networks` applies without widening the injected policy for anyone else.
     *
     * @param list<string> $networks CIDRs or bare addresses
     */
    public function withAllowedNetworks(array $networks): self
    {
        if ($networks === []) {
            return $this;
        }

        return new self($this->allowPrivate, $this->resolver, array_merge($this->allowedNetworks, array_map('strval', $networks)));
    }

    /**
     * @param bool $allowHttp false refuses plain `http://` (only `https://` passes). The default true keeps the behaviour every existing caller relies on;
     *        webhook delivery uses {@see WebhookDispatcher}'s `requireHttps` option and the per-destination `allow_http` flag instead of calling this with false.
     * @return array{host:string,port:int,ips:list<string>}|null null when the URL is not allowed
     */
    public function vet(string $url, bool $allowHttp = true): ?array
    {
        if ($url === '' || str_contains($url, '\\') || preg_match('/[\x00-\x20\x7f]/', $url)) {
            return null;
        }
        $parts = parse_url($url);
        if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host']) || isset($parts['user']) || isset($parts['pass'])) {
            return null;
        }
        $scheme = strtolower($parts['scheme']);
        if (!in_array($scheme, ['http', 'https'], true) || ($scheme === 'http' && !$allowHttp)) {
            return null;
        }
        $host = strtolower(rtrim(trim($parts['host'], '[]'), '.'));
        if ($host === '') {
            return null;
        }
        $port = (int) ($parts['port'] ?? ($scheme === 'https' ? 443 : 80));

        if (filter_var($host, FILTER_VALIDATE_IP)) {
            $ips = [$host];
        } else {
            // curl percent-decodes and IDN-converts the host of a URL, while the pin (CURLOPT_RESOLVE) is keyed on this exact text: a name that
            // is not plain DNS label characters (a%62c.example, a non-ASCII name) would be resolved by curl itself and escape the pin.
            if (preg_match('/^[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?$/D', $host) !== 1) {
                return null;
            }
            // CORE-DS-75 (CORE-27): a host that is only numbers (2130706433, 127.1, 0x7f.1, 0177.0.0.1) is an IPv4 address in one of its spellings, not a DNS name: libcurl turns it
            // into a dotted address before any lookup and would never consult the pin. A real name has a last label that is not a number.
            if (preg_match('/^(?:0x[0-9a-f]*|[0-9]+)(?:\.(?:0x[0-9a-f]*|[0-9]+)){0,3}$/D', $host) === 1 || preg_match('/(?:^|\.)(?:0x[0-9a-f]*|[0-9]+)$/D', $host) === 1) {
                return null;
            }
            try {
                $ips = ($this->resolver)($host);
            } catch (\Throwable) {
                return null;
            }
            $ips = array_values(array_filter($ips, static fn ($ip) => filter_var($ip, FILTER_VALIDATE_IP) !== false));
        }
        if ($ips === []) {
            return null;
        }
        if (!$this->allowPrivate) {
            foreach ($ips as $ip) {
                if (!self::isPublicIp($ip) && !$this->isAllowedInternal($ip)) {
                    return null;
                }
            }
        }

        return ['host' => $host, 'port' => $port, 'ips' => array_values(array_unique($ips))];
    }

    private function isAllowedInternal(string $ip): bool
    {
        if ($this->allowedNetworks === []) {
            return false;
        }
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return false;
        }
        // judge the embedded IPv4 of mapped / compatible / NAT64 forms
        if (strlen($bin) === 16 && (str_starts_with($bin, str_repeat("\0", 10) . "\xff\xff") || str_starts_with($bin, str_repeat("\0", 12)) || str_starts_with($bin, "\x00\x64\xff\x9b" . str_repeat("\0", 8)))) {
            $bin = substr($bin, 12);
            $ip = (string) inet_ntop($bin);
        }
        if (self::inAny($bin, self::NEVER_ALLOWED_V4) || self::inAny($bin, self::NEVER_ALLOWED_V6)) {
            return false;
        }

        return NetworkList::contains($this->allowedNetworks, $ip);
    }

    /**
     * CORE-DS-73: after a request, did curl really connect to one of the addresses that were vetted? The pin (CURLOPT_RESOLVE) is only a request; a spelling that curl normalises
     * itself, or a proxy, would ignore it. `CURLINFO_PRIMARY_IP` says where the connection went: anything else means the response must be discarded.
     *
     * @param mixed $primaryIp the value of curl_getinfo($ch, CURLINFO_PRIMARY_IP)
     * @param array{host:string,port:int,ips:list<string>} $target the vetted target
     */
    public static function connectedToVetted(mixed $primaryIp, array $target): bool
    {
        if (!is_string($primaryIp) || $primaryIp === '') {
            return false;
        }
        $got = @inet_pton(trim($primaryIp, '[]'));
        if ($got === false) {
            return false;
        }
        foreach ($target['ips'] as $ip) {
            if (@inet_pton($ip) === $got) {
                return true;
            }
        }

        return false;
    }

    public function isSafe(string $url, bool $allowHttp = true): bool
    {
        return $this->vet($url, $allowHttp) !== null;
    }

    /** Whether the URL is a plain `http://` one (any letter case). Malformed text is not http. */
    public static function isPlainHttp(string $url): bool
    {
        $scheme = parse_url($url, PHP_URL_SCHEME);

        return is_string($scheme) && strtolower($scheme) === 'http';
    }

    /**
     * For an edition's "save destination" form: a short, user-facing reason the URL cannot be used, or null when it can. Plain http is refused unless the destination
     * carries the explicit allow-http choice ($allowHttp, stored as the subscription option `allow_http`).
     */
    public function destinationProblem(string $url, bool $allowHttp = false): ?string
    {
        if (self::isPlainHttp($url) && !$allowHttp) {
            return 'Plain http:// destinations are not allowed. Use https://, or turn on "allow plain http" for this destination and accept that the payload and its signature travel unencrypted.';
        }

        return $this->vet($url) === null ? 'The URL is not allowed (it must be a public http(s) address with no credentials in it).' : null;
    }

    /** IPv4 ranges that are never public (CIDR). */
    private const NON_PUBLIC_V4 = [
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
        '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15',
        '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
        '168.63.129.16/32',   // CORE-API-6: the Azure Wire Server (platform endpoint of every Azure VM), not a public destination
    ];

    /** Never reachable even when listed in allowedNetworks: this-network, loopback, link-local/metadata, multicast, reserved/broadcast. */
    /** CORE-DS-73: the Alibaba (100.100.100.200) and Tailscale (100.100.100.100) service addresses live inside 100.64/10, which an administrator may list. CORE-API-6 (red team
     * 2026-11-21): the Azure Wire Server 168.63.129.16 (health probes, DHCP, guest agent); it is in NON_PUBLIC_V4 too, because this list is only consulted for an address that is not public. */
    private const NEVER_ALLOWED_V4 = ['0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/4', '240.0.0.0/4', '100.100.100.200/32', '100.100.100.100/32', '168.63.129.16/32'];

    /** CORE-DS-73: includes the AWS IMDS IPv6 address, which lies inside fc00::/7. */
    private const NEVER_ALLOWED_V6 = ['::/128', '::1/128', 'fe80::/10', 'ff00::/8', 'fd00:ec2::254/128'];

    /** IPv6 ranges that are never public (CIDR), including transition mechanisms that can tunnel to IPv4 (6to4, Teredo, local-use NAT64). */
    private const NON_PUBLIC_V6 = [
        '::/128', '::1/128', '100::/64', '2001::/32', '2001:2::/48', '2001:10::/28', '2001:db8::/32', '2002::/16',
        '64:ff9b:1::/48', '::ffff:0:0:0/96', 'fc00::/7', 'fe80::/10', 'fec0::/10', 'ff00::/8',
    ];

    public static function isPublicIp(string $ip): bool
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return false;
        }
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return false;
        }
        if (strlen($bin) === 4) {
            return !self::inAny($bin, self::NON_PUBLIC_V4);
        }
        if (self::inAny($bin, self::NON_PUBLIC_V6)) {
            return false;
        }
        // IPv4-mapped (::ffff:a.b.c.d), IPv4-compatible (::a.b.c.d), NAT64 (64:ff9b::/96): judge the embedded IPv4
        $embedded = null;
        if (str_starts_with($bin, str_repeat("\0", 10) . "\xff\xff") || str_starts_with($bin, str_repeat("\0", 12)) || str_starts_with($bin, "\x00\x64\xff\x9b" . str_repeat("\0", 8))) {
            $embedded = inet_ntop(substr($bin, 12));
        }

        return $embedded === false || $embedded === null ? true : self::isPublicIp($embedded);
    }

    /** @param list<string> $cidrs */
    private static function inAny(string $bin, array $cidrs): bool
    {
        foreach ($cidrs as $cidr) {
            [$net, $bits] = explode('/', $cidr);
            $netBin = inet_pton($net);
            if ($netBin === false || strlen($netBin) !== strlen($bin)) {
                continue;
            }
            $bits = (int) $bits;
            $bytes = intdiv($bits, 8);
            if (substr($bin, 0, $bytes) !== substr($netBin, 0, $bytes)) {
                continue;
            }
            $rem = $bits % 8;
            if ($rem === 0 || ((ord($bin[$bytes]) ^ ord($netBin[$bytes])) & ((0xff << (8 - $rem)) & 0xff)) === 0) {
                return true;
            }
        }

        return false;
    }

    /** @return list<string> */
    private static function dnsResolver(string $host): array
    {
        $ips = [];
        foreach (@dns_get_record($host, DNS_A + DNS_AAAA) ?: [] as $record) {
            if (!empty($record['ip'])) {
                $ips[] = $record['ip'];
            } elseif (!empty($record['ipv6'])) {
                $ips[] = $record['ipv6'];
            }
        }
        if ($ips === []) {
            $resolved = @gethostbyname($host);
            if ($resolved !== $host) {
                $ips[] = $resolved;
            }
        }

        return $ips;
    }
}
