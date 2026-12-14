<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln;

use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Rmm\Vuln\Feed\FeedBundle;
use RivetCore\Rmm\Vuln\Feed\FeedLoader;
use RivetCore\Rmm\Vuln\Feed\FeedSync;
use RivetCore\Rmm\Vuln\Feed\VulnFeedFetcherInterface;

/**
 * The write side of vulnerability scanning and its nightly step: sync the feeds (online, or nothing when the feed mode is offline), scan the devices whose software or
 * whose advisories changed, and prune what is old. Off until the `vulnerability_scan` sub-switch is on: while it is off {@see housekeeping()} returns immediately and
 * nothing here reads or writes a vulnerability table or opens a socket.
 *
 * @api
 */
final class VulnService
{
    public const FEATURE = 'vulnerability_scan';
    /** The feed is synced at most once in this many seconds (housekeeping may run every few minutes). */
    public const SYNC_INTERVAL_S = 72000;

    private readonly VulnStore $store;
    private readonly MuteRules $mutes;
    private readonly Matcher $matcher;
    private readonly FeedLoader $loader;

    public function __construct(private readonly Sql $sql, private readonly RmmSettings $settings, private readonly ?VulnFeedFetcherInterface $fetcher = null, ?AliasTable $aliases = null)
    {
        $this->store = new VulnStore($sql);
        $this->mutes = new MuteRules($sql);
        $this->matcher = new Matcher($sql, $this->store, $this->mutes, $aliases ?? new AliasTable($sql), $settings);
        $this->loader = new FeedLoader($this->store);
    }

    /** True when the configured downloader is the real HTTPS one (a test suite asserts this is never so). */
    public function usesNetwork(): bool
    {
        return $this->fetcher instanceof \RivetCore\Rmm\Vuln\Feed\CurlVulnFeedFetcher;
    }

    public function enabled(): bool
    {
        return $this->settings->featureOn(self::FEATURE);
    }

    public function mutes(): MuteRules
    {
        return $this->mutes;
    }

    public function matcher(): Matcher
    {
        return $this->matcher;
    }

    public function store(): VulnStore
    {
        return $this->store;
    }

    public function bundle(): FeedBundle
    {
        return new FeedBundle($this->loader, $this->store);
    }

    /**
     * The nightly step (called from the RMM housekeeping run).
     *
     * @return array<string,int|string>
     */
    public function housekeeping(int $shedLevel = 0): array
    {
        if (!$this->enabled()) {
            return [];
        }
        $out = [];
        $lim = $this->settings->limits();
        if ($shedLevel >= 1) {
            return ['vuln_skipped' => 'shed'];   // scanning is the first thing deferred under load
        }
        if ((int) $lim['vuln_feed_offline'] === 0 && $this->fetcher !== null && $this->syncDue()) {
            $s = $this->sync((int) $lim['vuln_sync_budget_s']);
            $out['vuln_feeds_fetched'] = $s['fetched'];
            $out['vuln_advisories_changed'] = $s['changed'];
            if ($s['errors'] !== []) {
                $out['vuln_feed_errors'] = count($s['errors']);
            }
        }
        $out['vuln_devices_scanned'] = $this->scanDue((int) $lim['vuln_scan_batch'], (int) $lim['vuln_scan_budget_s'])['scanned'];
        $out['vuln_findings_pruned'] = $this->prune((int) $lim['vuln_history_days']);

        return $out;
    }

    public function syncDue(): bool
    {
        $last = $this->sql->val("SELECT MAX(last_attempt_at) FROM rmm_vuln_feed_state WHERE source <> 'meta'");

        return $last === null || (string) $last < $this->sql->utcAt(-self::SYNC_INTERVAL_S);
    }

    /** @return array{fetched:int,not_modified:int,changed:int,errors:list<string>,stopped:?string} */
    public function sync(?int $budgetS = null): array
    {
        if ($this->fetcher === null) {
            return ['fetched' => 0, 'not_modified' => 0, 'changed' => 0, 'errors' => ['no_fetcher'], 'stopped' => 'no_fetcher'];
        }
        $budget = $budgetS ?? (int) $this->settings->limits()['vuln_sync_budget_s'];

        return (new FeedSync($this->sql, $this->store, $this->loader, $this->fetcher))->run($budget);
    }

    /**
     * Scan the devices whose software changed since their last scan, that were never scanned, or that were last scanned over a day ago (a mute may have expired and the feed
     * may have changed). Oldest first, bounded by a device count and a time budget; what is left is done by the next run.
     *
     * @return array{scanned:int,skipped:int,remaining:bool}
     */
    public function scanDue(int $batch, int $budgetS): array
    {
        $this->matcher->reset();
        // A rule that has expired since the device was last scanned must stop muting now, not at the next daily pass.
        $this->sql->run("UPDATE rmm_vuln_device_state SET last_scanned_at = '2000-01-01 00:00:00' WHERE device_id IN (SELECT x.device_id FROM (SELECT DISTINCT f.device_id FROM rmm_vuln_finding f
            JOIN rmm_vuln_mute m ON m.id = f.mute_rule_id WHERE f.status IN ('muted','accepted') AND m.expires_at IS NOT NULL AND m.expires_at <= ?) x)", [$this->sql->utcNow()]);
        $ids = $this->sql->all('SELECT d.device_id FROM endpoint_agent_devices d JOIN rmm_device_state s ON s.device_id = d.device_id LEFT JOIN rmm_vuln_device_state v ON v.device_id = d.device_id
            WHERE d.retired_at IS NULL AND d.revoked_at IS NULL AND s.software_at IS NOT NULL AND (v.device_id IS NULL OR s.software_at > v.last_scanned_at OR v.last_scanned_at < ?)
            ORDER BY (v.last_scanned_at IS NULL) DESC, v.last_scanned_at ASC, d.device_id ASC LIMIT ?', [$this->sql->utcAt(-86400), $batch + 1]);
        $deadline = microtime(true) + max(1, $budgetS);
        $scanned = 0;
        $skipped = 0;
        $n = 0;
        foreach ($ids as $r) {
            if ($n >= $batch || microtime(true) >= $deadline) {
                return ['scanned' => $scanned, 'skipped' => $skipped, 'remaining' => true];
            }
            ++$n;
            try {
                $res = $this->matcher->scanDevice((int) $r['device_id']);
                $res['scanned'] ? ++$scanned : ++$skipped;
            } catch (\Throwable $e) {
                error_log('rmm vulnerability scan: device ' . (int) $r['device_id'] . ': ' . get_class($e) . ': ' . $e->getMessage());
            }
        }

        return ['scanned' => $scanned, 'skipped' => $skipped, 'remaining' => false];
    }

    /** Scan one device now (a technician pressed rescan).
     *
     * @return array{scanned:bool,reason:string,open:int,new:int,fixed:int,covered:int,uncovered:int}
     */
    public function scanDevice(int $deviceId): array
    {
        $this->matcher->reset();

        return $this->matcher->scanDevice($deviceId, true);
    }

    /** @return int rows removed: fixed findings past the history window, and rows of devices that no longer exist */
    public function prune(int $historyDays): int
    {
        $n = $this->sql->run("DELETE FROM rmm_vuln_finding WHERE status = 'fixed' AND fixed_at < ? LIMIT 5000", [$this->sql->utcAt(-$historyDays * 86400)]);
        foreach (['rmm_vuln_finding', 'rmm_vuln_device_state'] as $t) {
            $n += $this->sql->run("DELETE x FROM $t x LEFT JOIN endpoint_agent_devices d ON d.device_id = x.device_id WHERE d.device_id IS NULL");
        }

        return $n;
    }
}
