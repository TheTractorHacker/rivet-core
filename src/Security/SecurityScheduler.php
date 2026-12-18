<?php

declare(strict_types=1);

namespace RivetCore\Security;

use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\ClamAv\ClamAvScheduler;
use RivetCore\Security\ClamAv\ClamAvService;
use RivetCore\Security\Wazuh\WazuhScheduledSync;

/**
 * The scheduled work of the Security module, called by the housekeeping pass of {@see \RivetCore\Rmm\RmmModule::housekeeping()}. Every step is a no-op, with no
 * query on a security table, while its switch is off: nothing at all unless `security_config` is on; the ClamAV steps need `clamav`; the provider health check
 * and the alerter need `security_providers`; the Wazuh sync needs `wazuh`.
 *
 *  - every pass (cheap, indexed): finished ClamAV reports not applied yet ({@see ClamAvService::applyPending()}), then due ClamAV scans ({@see ClamAvScheduler::runDue()}).
 *  - every `$statusEvery` seconds (default 15 minutes; not under load): the scheduled ClamAV status pass ({@see ClamAvScheduler::runStatusDue()}): one signed
 *    `clamav_status` job for each device that announced `clamav:status` and has no ClamAV state, or one older than `$statusMaxAge` (default 24 hours), at most
 *    `$statusLimit` (default 200) per pass. Its slot in `security_job_run` is named `clamav_status`: `last_run_at` is the "last status pass".
 *  - every `$healthEvery` seconds (default 300): {@see SecurityHealthMonitor::run()}, then {@see SecurityAlerter::run()}.
 *  - every pass while `config_management` is on: due scheduled configuration deployments are released ({@see Config\ConfigDeploymentService::releaseDue()}), the
 *    agent jobs of started deployments are queued and the finished ones applied ({@see Config\ConfigAgentDispatcher}).
 *  - every `$driftEvery` seconds (default 6 hours) while `config_management` is on: a `sec_config_hash` drift check of every device with a verified baseline.
 *  - every `$wazuhEvery` seconds (default 900): {@see WazuhScheduledSync::run()}.
 *
 * The slow steps claim their slot in `security_job_run` with one compare-and-set statement, so two cron processes never both run one. Under load (shed level 1) the
 * scans are not queued; at level 2 or above nothing runs. A step that throws is logged by class and the others still run.
 *
 * @api
 */
final class SecurityScheduler
{
    /**
     * @param \Closure():ClamAvService $clamav
     * @param \Closure():ClamAvScheduler $clamavScans
     * @param \Closure():SecurityHealthMonitor $monitor
     * @param \Closure():SecurityAlerter $alerter
     * @param \Closure():?WazuhScheduledSync $wazuh null when Wazuh cannot be built (no envelope)
     * @param \Closure(int):?array<string,mixed> $deviceLookup device id => device row
     * @param \Closure(int):int $releaseDue releases the due scheduled configuration deployments of one client ({@see \RivetCore\Security\Config\ConfigDeploymentService::releaseDue()}); used while `config_management` is on
     * @param \Closure():\RivetCore\Security\Config\ConfigAgentDispatcher $configAgent queues the agent jobs of started deployments, applies finished ones and queues the drift checks; used while `config_management` is on
     */
    public function __construct(
        private readonly Sql $sql,
        private readonly RmmSettings $settings,
        private readonly \Closure $clamav,
        private readonly \Closure $clamavScans,
        private readonly \Closure $monitor,
        private readonly \Closure $alerter,
        private readonly \Closure $wazuh,
        private readonly \Closure $deviceLookup,
        private readonly \Closure $releaseDue,
        private readonly \Closure $configAgent,
        private readonly int $healthEvery = 300,
        private readonly int $wazuhEvery = 900,
        private readonly int $driftEvery = 21600,
        private readonly int $statusEvery = 900,
        private readonly int $statusMaxAge = ClamAvScheduler::STATUS_MAX_AGE_SECONDS,
        private readonly int $statusLimit = ClamAvScheduler::STATUS_LIMIT,
    ) {
    }

    /** @return array<string,int> what was done, empty while the module is off */
    public function run(int $shedLevel = 0): array
    {
        $out = [];
        if ($shedLevel >= 2 || !$this->settings->featureOn('security_config')) {
            return $out;
        }
        if ($this->settings->featureOn('clamav')) {
            $this->step('clamav', function () use (&$out, $shedLevel): void {
                $out['security_clamav_applied'] = ($this->clamav)()->applyPending(100, $this->deviceLookup);
                if ($shedLevel < 1) {
                    $out['security_clamav_scans_queued'] = ($this->clamavScans)()->runDue($this->deviceLookup);
                }
            }, $out);
            if ($shedLevel < 1 && $this->claim('clamav_status', $this->statusEvery)) {
                $this->step('clamav status', function () use (&$out): void {
                    $r = ($this->clamavScans)()->runStatusDue($this->statusMaxAge, $this->statusLimit);
                    $out['security_clamav_status_queued'] = $r['queued'];
                    $out['security_clamav_status_already_waiting'] = $r['already_waiting'];
                    $out['security_clamav_status_unsupported'] = $r['skipped_unsupported'];
                    $out['security_clamav_status_refused'] = $r['refused'];
                    $out['security_clamav_status_capped'] = $r['capped'];
                }, $out);
            }
        }
        if ($this->settings->featureOn('config_management')) {
            $this->step('config', function () use (&$out): void {
                $n = 0;
                foreach ($this->sql->all("SELECT DISTINCT client_id FROM security_config_deployment WHERE state = 'scheduled' AND scheduled_at <= ? LIMIT 200", [$this->sql->utcNow()]) as $row) {
                    $n += ($this->releaseDue)((int) $row['client_id']);
                }
                $out['security_config_released'] = $n;
                $agent = ($this->configAgent)();
                $out['security_config_dispatched'] = $agent->dispatchQueued();
                $out['security_config_applied'] = $agent->sweep();
            }, $out);
            if ($this->claim('config_drift', $this->driftEvery)) {
                $this->step('config drift', function () use (&$out): void {
                    $out['security_config_drift_checks'] = ($this->configAgent)()->checkAllDrift();
                }, $out);
            }
        }
        if ($this->settings->featureOn('security_providers') && $this->claim('health', $this->healthEvery)) {
            $this->step('health', function () use (&$out): void {
                $h = ($this->monitor)()->run();
                $out['security_health_checked'] = $h['checked'];
                $a = ($this->alerter)()->run();
                $out['security_alerts_opened'] = $a['opened'];
                $out['security_alerts_resolved'] = $a['resolved'];
            }, $out);
        }
        if ($this->settings->featureOn('wazuh') && $this->claim('wazuh_sync', $this->wazuhEvery)) {
            $this->step('wazuh', function () use (&$out): void {
                $w = ($this->wazuh)();
                if ($w !== null) {
                    $r = $w->run();
                    $out['security_wazuh_clients'] = $r['clients'];
                    $out['security_wazuh_findings'] = $r['findings'];
                }
            }, $out);
        }

        return $out;
    }

    /** @param array<string,int> $out */
    private function step(string $name, \Closure $do, array &$out): void
    {
        try {
            $do();
        } catch (\Throwable $e) {
            error_log('rmm housekeeping (security ' . $name . '): ' . get_class($e));   // e.g. migration 0071 not applied yet
        }
    }

    /** True for exactly one caller per period: an UPDATE that only matches when the last run is older than the period, or the insert of the first row. */
    private function claim(string $name, int $everySeconds): bool
    {
        $now = $this->sql->utcNow();
        try {
            if ($this->sql->run('UPDATE security_job_run SET last_run_at = ? WHERE name = ? AND last_run_at <= ?', [$now, $name, $this->sql->utcAt(-$everySeconds)]) === 1) {
                return true;
            }

            return $this->sql->run('INSERT IGNORE INTO security_job_run (name, last_run_at) VALUES (?, ?)', [$name, $now]) === 1;
        } catch (\Throwable $e) {
            error_log('rmm housekeeping (security schedule): ' . get_class($e));

            return false;
        }
    }
}
