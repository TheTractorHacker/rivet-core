<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln\Feed;

use RivetCore\Rmm\Vuln\Ecosystem;

/** The feed locations and the egress rule: https only, a fixed allow-list of hosts, no credentials, no port, no redirect off the list. @internal */
final class FeedUrls
{
    public const HOSTS = ['osv-vulnerabilities.storage.googleapis.com', 'www.cisa.gov', 'services.nvd.nist.gov'];
    public const KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
    /** Hard cap on one download (bytes). The largest OSV ecosystem archive is well under this. */
    public const MAX_BYTES = 400_000_000;

    public static function osv(string $ecosystem): string
    {
        return 'https://osv-vulnerabilities.storage.googleapis.com/' . str_replace(' ', '%20', $ecosystem) . '/all.zip';
    }

    public static function allowed(string $url): bool
    {
        $p = parse_url($url);
        if (!is_array($p) || ($p['scheme'] ?? '') !== 'https' || isset($p['user']) || isset($p['pass']) || isset($p['port']) || isset($p['fragment']) || isset($p['query'])) {
            return false;
        }
        if (preg_match('/[\x00-\x20\x7f\\\\]/', $url) === 1) {
            return false;
        }

        return in_array(strtolower((string) ($p['host'] ?? '')), self::HOSTS, true);
    }

    /**
     * The ecosystem names whose archives Core would download for a device OS name (all sources tried).
     *
     * @return list<string>
     */
    public static function ecosystemsFor(string $osName): array
    {
        $out = [];
        foreach (['dpkg', 'rpm', 'apk'] as $source) {
            $r = Ecosystem::resolve($source, $osName);
            if ($r !== null) {
                $out[$r['ecosystem']] = $r['ecosystem'];
            }
        }

        return array_values($out);
    }
}
