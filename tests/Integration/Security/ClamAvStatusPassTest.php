<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use PHPUnit\Framework\TestCase;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Migration\MigrationRunner;
use RivetCore\Rmm\Device\DeviceState;
use RivetCore\Rmm\Job\JobService;
use RivetCore\Rmm\Job\JobTypeRegistry;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\ClamAv\ClamAvJobTypes;
use RivetCore\Security\ClamAv\ClamAvScheduler;
use RivetCore\Security\ClamAv\ClamAvService;
use RivetCore\Security\ClamAv\QuarantineStore;
use RivetCore\Security\SecurityDeviceStateStore;
use RivetCore\Security\SecurityFindingStore;
use RivetCore\Security\SecurityScheduler;
use RivetCore\Testing\InMemoryRmmBridge;
use RivetCore\Testing\InMemorySecretBox;
use RivetCore\Tests\Support\FixedClock;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\ScratchDb;

/** The scheduled ClamAV status pass (ClamAvScheduler::runStatusDue(), SecurityScheduler) against a real scratch database (skipped without one). */
final class ClamAvStatusPassTest extends TestCase
{
    private MysqliDatabase $db;
    private Sql $sql;
    private RmmSettings $settings;
    private ClamAvScheduler $scheduler;
    private SecurityDeviceStateStore $states;
    private ClamAvService $svc;
    private int $n = 0;

    protected function setUp(): void
    {
        $m = ScratchDb::connect();
        if ($m === null) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME not set (scratch DB required).');
        }
        $this->db = new MysqliDatabase($m);
        (new MigrationRunner($this->db, CoreMigrations::all(), new FixedClock()))->run();
        foreach (['clamav_job', 'security_device_state', 'security_job_run', 'endpoint_agent_jobs', 'rmm_device_state', 'endpoint_agent_devices'] as $t) {
            $this->db->execute("DELETE FROM `$t`");
        }
        $this->sql = new Sql($this->db, new FixedClock());
        $this->settings = new RmmSettings($this->sql, new InMemorySecretBox(), new InMemoryRmmBridge());
        $this->switches(['jobs' => true, 'security_config' => true, 'security_providers' => true, 'clamav' => true]);
        $registry = JobTypeRegistry::withDefaults();
        ClamAvJobTypes::register($registry);
        $this->states = new SecurityDeviceStateStore($this->sql);
        $jobs = new JobService($this->sql, $this->settings, $registry, null, null, new DeviceState($this->sql));
        $this->svc = new ClamAvService($this->sql, $jobs, $this->settings, new SecurityFindingStore($this->sql), $this->states, new QuarantineStore($this->sql));
        $this->scheduler = new ClamAvScheduler($this->sql, $this->settings, $this->svc);
    }

    /** @param array<string,bool> $features */
    private function switches(array $features): void
    {
        $this->settings->set(['features_json' => json_encode($features)]);
    }

    /** @param list<string> $caps */
    private function device(int $client = 3, array $caps = ['clamav:status', 'clamav:scan'], string $link = 'linked'): int
    {
        ++$this->n;
        $this->db->execute("INSERT INTO endpoint_agent_devices (install_id, hostname, os, client_id, link_state, first_seen_at) VALUES (?, ?, 'linux', ?, ?, ?)",
            [sprintf('00000000-0000-4000-8000-%012d', $this->n + 7700), 'H' . $this->n, $client, $link, gmdate('Y-m-d H:i:s')]);
        $id = (int) $this->db->fetchOne('SELECT MAX(device_id) m FROM endpoint_agent_devices')['m'];
        $this->db->execute('INSERT INTO rmm_device_state (device_id, platform, capabilities_json) VALUES (?, ?, ?)', [$id, 'linux', json_encode($caps)]);

        return $id;
    }

    private function state(int $client, int $device, int $ageSeconds): void
    {
        $this->db->execute("INSERT INTO security_device_state (client_id, device_id, provider, service_health, updated_at) VALUES (?, ?, 'clamav', 'ok', ?)", [$client, $device, $this->sql->utcAt(-$ageSeconds)]);
    }

    private function statusJobs(): int
    {
        return (int) $this->db->fetchOne("SELECT COUNT(*) c FROM endpoint_agent_jobs WHERE type = 'clamav_status'")['c'];
    }

    public function testDeviceWithoutStateIsQueuedOnceAsTheSystem(): void
    {
        $d = $this->device();
        $r = $this->scheduler->runStatusDue();
        $this->assertSame(['queued' => 1, 'already_waiting' => 0, 'skipped_unsupported' => 0, 'refused' => 0, 'capped' => 0], $r);
        $row = (array) $this->db->fetchOne("SELECT * FROM clamav_job WHERE device_id = $d");
        $this->assertSame('clamav_status', $row['type']);
        $this->assertSame('schedule', $row['source']);
        $this->assertNull($row['requested_by']);
        $job = (array) $this->db->fetchOne('SELECT * FROM endpoint_agent_jobs WHERE job_id = ?', [$row['job_id']]);
        $this->assertSame('queued', $job['state']);
        $this->assertSame('{}', $job['params_json']);
    }

    public function testFreshStateIsNotQueuedAndStaleStateIs(): void
    {
        $fresh = $this->device();
        $stale = $this->device();
        $this->state(3, $fresh, 3600);
        $this->state(3, $stale, 90000);
        $r = $this->scheduler->runStatusDue();
        $this->assertSame(1, $r['queued']);
        $this->assertSame(0, (int) $this->db->fetchOne("SELECT COUNT(*) c FROM clamav_job WHERE device_id = $fresh")['c']);
        $this->assertSame(1, (int) $this->db->fetchOne("SELECT COUNT(*) c FROM clamav_job WHERE device_id = $stale")['c']);
    }

    public function testMaxAgeIsAnOption(): void
    {
        $d = $this->device();
        $this->state(3, $d, 7200);
        $this->assertSame(0, $this->scheduler->runStatusDue(86400)['queued']);
        $this->assertSame(1, $this->scheduler->runStatusDue(3600)['queued']);
    }

    public function testAPendingStatusJobIsNeverDuplicated(): void
    {
        $this->device();
        $this->assertSame(1, $this->scheduler->runStatusDue()['queued']);
        $r = $this->scheduler->runStatusDue();
        $this->assertSame(0, $r['queued']);
        $this->assertSame(1, $r['already_waiting']);
        $this->assertSame(1, $this->statusJobs());
    }

    public function testAFailedOrExpiredJobIsNotRetriedEveryPass(): void
    {
        $this->device();
        $this->scheduler->runStatusDue();
        $this->db->execute("UPDATE endpoint_agent_jobs SET state = 'expired', finished_at = ?", [gmdate('Y-m-d H:i:s')]);
        $r = $this->scheduler->runStatusDue();
        $this->assertSame(0, $r['queued']);
        $this->assertSame(1, $this->statusJobs());
        // after the retry window it is asked again
        $this->db->execute('UPDATE clamav_job SET created_at = ?', [$this->sql->utcAt(-ClamAvScheduler::STATUS_RETRY_AFTER_SECONDS - 60)]);
        $this->assertSame(1, $this->scheduler->runStatusDue()['queued']);
    }

    public function testDevicesWithoutTheCapabilityAreSkippedAndCounted(): void
    {
        $this->device(3, ['clamav:scan']);
        $this->device(3, []);
        $noRow = $this->device();
        $this->db->execute('DELETE FROM rmm_device_state WHERE device_id = ?', [$noRow]);
        $ok = $this->device();
        $r = $this->scheduler->runStatusDue();
        $this->assertSame(1, $r['queued']);
        $this->assertSame(3, $r['skipped_unsupported']);
        $this->assertSame(1, (int) $this->db->fetchOne("SELECT COUNT(*) c FROM clamav_job WHERE device_id = $ok")['c']);
    }

    public function testRevokedRetiredRejectedAndPanelDevicesAreIgnored(): void
    {
        $a = $this->device();
        $b = $this->device();
        $this->device(3, ['clamav:status'], 'rejected');
        $this->device(3, ['clamav:status'], 'panel');
        $this->device(3, ['clamav:status'], 'pending_approval');
        $this->db->execute('UPDATE endpoint_agent_devices SET revoked_at = ? WHERE device_id = ?', [gmdate('Y-m-d H:i:s'), $a]);
        $this->db->execute('UPDATE endpoint_agent_devices SET retired_at = ? WHERE device_id = ?', [gmdate('Y-m-d H:i:s'), $b]);
        $this->assertSame(['queued' => 0, 'already_waiting' => 0, 'skipped_unsupported' => 0, 'refused' => 0, 'capped' => 0], $this->scheduler->runStatusDue());
    }

    public function testTheCapIsRespectedAndTheRestFollowsNextPass(): void
    {
        for ($i = 0; $i < 5; ++$i) {
            $this->device();
        }
        $r = $this->scheduler->runStatusDue(86400, 2);
        $this->assertSame(2, $r['queued']);
        $this->assertSame(3, $r['capped']);
        $r = $this->scheduler->runStatusDue(86400, 2);
        $this->assertSame(2, $r['queued']);
        $this->assertSame(2, $r['already_waiting']);
        $this->assertSame(1, $r['capped']);
        $this->assertSame(4, $this->statusJobs());
    }

    public function testDevicesWithoutStateComeBeforeTheStalest(): void
    {
        $stale = $this->device();
        $this->state(3, $stale, 200000);
        $never = $this->device();
        $this->scheduler->runStatusDue(86400, 1);
        $this->assertSame(1, (int) $this->db->fetchOne("SELECT COUNT(*) c FROM clamav_job WHERE device_id = $never")['c']);
        $this->assertSame(0, (int) $this->db->fetchOne("SELECT COUNT(*) c FROM clamav_job WHERE device_id = $stale")['c']);
    }

    public function testSwitchesOffQueueNothing(): void
    {
        $this->device();
        foreach ([['clamav' => false, 'security_config' => true, 'security_providers' => true, 'jobs' => true], ['clamav' => true, 'jobs' => true], []] as $f) {
            $this->switches($f);
            $this->assertSame(0, $this->scheduler->runStatusDue()['queued']);
        }
        $this->assertSame(0, $this->statusJobs());
        // the clamav switch on but the jobs switch off: the job service refuses; the pass ends and counts it, no ledger row is left
        $this->switches(['clamav' => true, 'security_config' => true, 'security_providers' => true, 'jobs' => false]);
        $this->device();
        $r = $this->scheduler->runStatusDue();
        $this->assertSame(0, $r['queued']);
        $this->assertSame(1, $r['refused']);
        $this->assertSame(0, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM clamav_job')['c']);
    }

    public function testEachDeviceIsJudgedByItsOwnClientsState(): void
    {
        $a = $this->device(3);
        $b = $this->device(4);
        $this->state(3, $a, 60);
        $this->state(3, $b, 60);   // a state row filed under another client than the device's: it never counts for it
        $r = $this->scheduler->runStatusDue();
        $this->assertSame(1, $r['queued']);
        $this->assertSame(1, (int) $this->db->fetchOne("SELECT COUNT(*) c FROM clamav_job WHERE device_id = $b AND client_id = 4")['c']);
        $this->assertSame(0, (int) $this->db->fetchOne("SELECT COUNT(*) c FROM clamav_job WHERE device_id = $a")['c']);
    }

    public function testSecurityPassReportsASummaryAndClaimsItsSlot(): void
    {
        $this->device();
        $this->device(3, []);
        $sched = new SecurityScheduler($this->sql, $this->settings, fn () => $this->svc, fn () => $this->scheduler,
            fn () => throw new \LogicException('unused'), fn () => throw new \LogicException('unused'), fn () => null, static fn (int $id): ?array => null,
            static fn (int $c): int => 0, fn () => throw new \LogicException('unused'), 300, 900, 21600, 900, 86400, 200);
        $out = $sched->run();
        $this->assertSame(1, $out['security_clamav_status_queued']);
        $this->assertSame(1, $out['security_clamav_status_unsupported']);
        $this->assertSame(0, $out['security_clamav_status_capped']);
        $this->assertNotNull($this->db->fetchOne("SELECT 1 FROM security_job_run WHERE name = 'clamav_status'"));
        $this->assertArrayNotHasKey('security_clamav_status_queued', $sched->run(), 'a second pass inside the interval does not run');
        $this->assertSame(1, $this->statusJobs());
        $this->assertSame([], $sched->run(2), 'under heavy load nothing runs');
    }
}
