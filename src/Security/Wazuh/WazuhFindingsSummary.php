<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Security\FindingStatus;
use RivetCore\Security\SecurityFinding;
use RivetCore\Security\Severity;

/**
 * Turns Wazuh's current counts (vulnerabilities by severity, failed SCA checks, files in the FIM state) into at most one {@see SecurityFinding} per
 * linked agent and kind. A finding is a count and a link to the Wazuh dashboard, nothing more: no vulnerability, check or file record is read or kept.
 * Counts of zero produce no finding. `ref` is the connection's dashboard link (its `dashboard_link_template` with `{agent_id}` and `{kind}` replaced, else
 * the dashboard URL), or an empty string when none is configured.
 *
 * External ids are `agent:<id>:vulnerability`, `agent:<id>:sca` and `agent:<id>:fim`, so a repeated run refreshes the same findings.
 *
 * @api
 */
final class WazuhFindingsSummary
{
    public const KIND_VULNERABILITY = 'vulnerability';
    public const KIND_SCA = 'sca';
    public const KIND_FIM = 'fim';

    /** @var list<string> the kinds whose index was missing in the last {@see summarise()}: their findings were not read, so nothing may be resolved from the result */
    public array $missingKinds = [];

    /** @var array<string,string> kind => `ok`, `index_missing` (the Indexer answered 404) or `read_failed`, for the kinds read in the last {@see summarise()} */
    public array $kindStatus = [];

    /**
     * @param array<string,int> $links Wazuh agent id => device id (only linked agents are summarised)
     * @param array<string,string> $packageText agent id => the sentence of its stored package list ({@see \RivetCore\Security\Wazuh\Packages\PackageSummary}); used instead of the total number of vulnerabilities
     * @return list<SecurityFinding>
     */
    public function summarise(int $clientId, WazuhConnection $conn, WazuhIndexerClient $indexer, array $links, \DateTimeImmutable $now, bool $includeFim = true, array $packageText = []): array
    {
        $ids = array_map('strval', array_keys($links));
        if ($ids === []) {
            return [];
        }
        $out = [];
        $this->missingKinds = [];
        $this->kindStatus = [];
        $first = null;
        $read = function (string $kind, \Closure $do) use (&$first): array {
            try {
                $r = $do();
                $this->kindStatus[$kind] = 'ok';

                return $r;
            } catch (\Throwable $e) {
                // one kind that cannot be read leaves only that kind unread: the others are still imported and may still resolve
                $first ??= $e;
                $this->kindStatus[$kind] = $e instanceof WazuhException && $e->getCode() === WazuhException::NOT_FOUND ? 'index_missing' : 'read_failed';
                $this->missingKinds[] = $kind;

                return [];
            }
        };
        foreach ($read(self::KIND_VULNERABILITY, static fn (): array => $indexer->vulnerabilitiesBySeverity($ids)) as $agent => $bySev) {
            $total = array_sum($bySev);
            if ($total <= 0) {
                continue;
            }
            $worst = Severity::Info;
            $parts = [];
            foreach (['critical', 'high', 'medium', 'low'] as $s) {
                if (($bySev[$s] ?? 0) > 0) {
                    $parts[] = $bySev[$s] . ' ' . $s;
                    $sev = Severity::from($s);
                    if ($sev->rank() > $worst->rank()) {
                        $worst = $sev;
                    }
                }
            }
            $out[] = $this->finding($clientId, $conn, (string) $agent, $links, self::KIND_VULNERABILITY, $worst, $packageText[(string) $agent] ?? $total . ' ' . ($total === 1 ? 'vulnerability' : 'vulnerabilities') . ($parts === [] ? '' : ' (' . implode(', ', $parts) . ')'), $now);
        }
        foreach ($read(self::KIND_SCA, static fn (): array => $indexer->scaFailedByAgent($ids)) as $agent => $n) {
            if ($n > 0) {
                $out[] = $this->finding($clientId, $conn, (string) $agent, $links, self::KIND_SCA, Severity::Medium, $n . ' failed SCA ' . ($n === 1 ? 'check' : 'checks'), $now);
            }
        }
        if ($includeFim) {
            foreach ($read(self::KIND_FIM, static fn (): array => $indexer->fimFilesByAgent($ids)) as $agent => $n) {
                if ($n > 0) {
                    $out[] = $this->finding($clientId, $conn, (string) $agent, $links, self::KIND_FIM, Severity::Info, $n . ' ' . ($n === 1 ? 'file' : 'files') . ' under file integrity monitoring', $now);
                }
            }
        }

        if ($first !== null && !in_array('ok', $this->kindStatus, true)) {
            throw $first;   // nothing could be read at all: an outage, not a missing kind
        }

        return $out;
    }

    /** @param array<string,int> $links */
    private function finding(int $clientId, WazuhConnection $conn, string $agent, array $links, string $kind, Severity $sev, string $title, \DateTimeImmutable $now): SecurityFinding
    {
        return new SecurityFinding(WazuhProvider::ID, $clientId, $links[$agent] ?? null, $sev, $kind, $title . ' (Wazuh agent ' . $agent . ')', self::link($conn, $agent, $kind), $now, $now, 'agent:' . $agent . ':' . $kind, FindingStatus::Open);
    }

    public static function link(WazuhConnection $conn, string $agentId, string $kind): string
    {
        $base = $conn->dashboardUrl;
        if ($base === null || !self::isHttps($base)) {
            return '';
        }
        if ($conn->dashboardLinkTemplate !== null && $conn->dashboardLinkTemplate !== '') {
            $url = strtr($conn->dashboardLinkTemplate, ['{agent_id}' => rawurlencode($agentId), '{kind}' => rawurlencode($kind)]);
            if (self::isHttps($url) && self::sameOrigin($url, $base)) {
                return $url;
            }
        }

        return $base;
    }

    /** Same scheme, host and port, compared as parsed values (a string prefix would accept `https://wazuh.example.com.evil.test/`). */
    private static function sameOrigin(string $url, string $base): bool
    {
        $a = parse_url($url);
        $b = parse_url($base);
        if (!is_array($a) || !is_array($b) || !isset($a['host'], $b['host']) || isset($a['user']) || isset($a['pass'])) {
            return false;
        }

        return strtolower((string) $a['host']) === strtolower((string) $b['host']) && ($a['port'] ?? 443) === ($b['port'] ?? 443);
    }

    private static function isHttps(string $url): bool
    {
        return preg_match('#^https://[^\s\\\\]+$#iD', $url) === 1;
    }
}
