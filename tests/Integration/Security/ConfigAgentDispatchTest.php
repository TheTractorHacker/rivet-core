<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use PHPUnit\Framework\TestCase;
use RivetCore\Crypto\Envelope;
use RivetCore\Crypto\KeyRing;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Migration\MigrationRunner;
use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Http\RmmRequest;
use RivetCore\Rmm\Http\RmmResponse;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityRoleResolver;
use RivetCore\Testing\FakeWazuhServer;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\RmmHarness;

/**
 * Configuration deployments and drift checks reach the agents as signed jobs and the agents' reports come back (the host side of sec_config_apply and
 * sec_config_hash), through the real technician API, module, job service and housekeeping against a scratch database (skipped without one).
 */
final class ConfigAgentDispatchTest extends TestCase
{
    private const SUPER = 1;
    private const BODY = '{"clamd.MaxThreads": 8, "freshclam.Checks": 12}';
    private const FILES = ['clamd.conf', 'freshclam.conf'];

    private RmmHarness $h;
    private int $a;
    private int $b;

    protected function setUp(): void
    {
        if (!getenv('RIVETCORE_TEST_DB_NAME') || !str_contains((string) getenv('RIVETCORE_TEST_DB_NAME'), 'scratch')) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME (a scratch database) not set.');
        }
        $policy = new AllowUsersPolicy([self::SUPER => true]);
        $roles = new class implements SecurityRoleResolver {
            public function roleOf(int $userId, int $clientId): string
            {
                return 'super_admin';
            }
        };
        $this->h = new RmmHarness(options: ['security_envelope' => new Envelope(KeyRing::single(random_bytes(32), 'k1')), 'security_roles' => $roles, 'wazuh_transport' => new FakeWazuhServer()], policy: $policy);
        (new MigrationRunner($this->h->db, CoreMigrations::all(), $this->h->clock))->run();
        foreach (['security_job_run', 'security_config_job', 'security_config_profile', 'security_config_revision', 'security_config_approval', 'security_config_deployment', 'security_config_deployment_device', 'security_config_applied',
            'security_config_drift', 'security_config_setting', 'endpoint_agent_jobs'] as $t) {
            $this->h->mysqli->query("DELETE FROM `$t`");
        }
        $this->h->enable();
        $this->a = $this->h->clientA;
        $this->b = $this->h->clientB;
    }

    protected function tearDown(): void
    {
        RmmHarness::closeAll();
    }

    /** @param array<string,bool> $f */
    private function on(array $f): void
    {
        $this->h->module->settings()->set(['features_json' => json_encode($f)]);
    }

    private function all(): void
    {
        $this->on(['jobs' => true, 'security_config' => true, 'security_providers' => true, 'clamav' => true, 'config_management' => true]);
    }

    /**
     * @param list<string> $seg
     * @param array<string,mixed>|null $body
     * @return array{0:int,1:array<string,mixed>}
     */
    private function call(string $method, array $seg, array $query = [], ?array $body = null): array
    {
        $stream = null;
        if ($body !== null) {
            $stream = fopen('php://memory', 'w+');
            fwrite($stream, (string) json_encode($body));
            rewind($stream);
        }
        $res = $this->h->module->technicianApi()->handle(new RmmRequest($method, 'endpoint_devices', $seg, $query, [], '127.0.0.1', null, true, null, $stream), new RmmPrincipal(self::SUPER, 'u1'));
        $this->assertInstanceOf(RmmResponse::class, $res);
        $json = json_decode($res->body, true);

        return [$res->status, is_array($json) ? $json : []];
    }

    private function device(int $client, string $host, array $caps = ['securitycfg:apply', 'securitycfg:hash', 'securitycfg:preserve'], string $os = 'linux'): int
    {
        static $n = 0;
        ++$n;
        $this->h->db->execute("INSERT INTO endpoint_agent_devices (install_id, hostname, os, client_id, link_state, last_ip, first_seen_at) VALUES (?, ?, ?, ?, 'linked', '10.0.0.5', ?)", [sprintf('00000000-0000-4000-8000-%012d', $n + 9000), $host, $os, $client, gmdate('Y-m-d H:i:s')]);
        $id = (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
        $this->h->db->execute('INSERT INTO rmm_device_state (device_id, platform, capabilities_json) VALUES (?, ?, ?)', [$id, $os, json_encode($caps)]);

        return $id;
    }

    /** @return array{0:string,1:int} the revision's content hash and a deployment (draft) of it to the devices */
    private function deployment(array $devices, array $tests = [], string $name = 'Workstations', string $body = self::BODY): array
    {
        [$s, $p] = $this->call('POST', ['security_config', 'profiles'], [], ['client_id' => $this->a, 'provider' => 'clamav', 'name' => $name, 'format' => 'json', 'layer' => 'client', 'body' => $body]);
        $this->assertSame(201, $s, json_encode($p));
        [$s, $rev] = $this->call('POST', ['security_config', 'profiles', (string) $p['id'], 'publish'], [], ['client_id' => $this->a]);
        $this->assertSame(201, $s, json_encode($rev));
        [$s, $dep] = $this->call('POST', ['security_config', 'deployments'], [], ['client_id' => $this->a, 'revision_id' => $rev['id'], 'device_ids' => $devices, 'test_device_ids' => $tests]);
        $this->assertSame(201, $s, json_encode($dep));

        return [(string) $rev['content_hash'], (int) $dep['id']];
    }

    private function start(int $dep, string $verb = 'start', array $extra = []): array
    {
        [$s, $j] = $this->call('POST', ['security_config', 'deployments', (string) $dep, $verb], [], ['client_id' => $this->a] + $extra);
        $this->assertContains($s, [200, 201], json_encode($j));

        return $j;
    }

    /** @return list<array<string,mixed>> */
    private function jobs(string $type, ?int $device = null): array
    {
        return $this->h->db->fetchAll('SELECT * FROM endpoint_agent_jobs WHERE type = ?' . ($device === null ? '' : ' AND device_id = ' . $device) . ' ORDER BY created_at, job_id', [$type]);
    }

    private function deviceState(int $dep, int $device): string
    {
        return (string) $this->h->db->fetchOne('SELECT state FROM security_config_deployment_device WHERE deployment_id = ? AND device_id = ?', [$dep, $device])['state'];
    }

    private function okReport(string $file, string $hash, array $over = []): string
    {
        return (string) json_encode($over + ['v' => 1, 'ok' => true, 'file' => $file, 'states' => ['downloading', 'validating', 'applying', 'verifying', 'successful'], 'effective_hash' => $hash, 'present' => true, 'healthy' => true, 'rolled_back' => false]);
    }

    /** The agent reports one job. */
    private function agentReports(int $device, string $jobId, string $state, string $output): void
    {
        $now = gmdate('Y-m-d\TH:i:s\Z');
        $this->h->module->jobs()->report((array) $this->h->module->devices()->find($device), ['job_id' => $jobId, 'attempt' => 1, 'state' => $state, 'output' => $output, 'exit_code' => $state === 'succeeded' ? 0 : 1, 'started_at' => $now, 'finished_at' => $now]);
    }

    public function testSwitchOffQueuesNothingAndRegistersNoJobType(): void
    {
        $this->on(['jobs' => true, 'security_config' => true, 'security_providers' => true, 'clamav' => true]);
        $dev = $this->device($this->a, 'a1');
        $this->assertFalse($this->h->module->jobs()->registry()->has('sec_config_apply'));
        $this->assertFalse($this->h->module->jobs()->registry()->has('sec_config_hash'));
        $this->assertSame(0, $this->h->module->configAgent()->dispatchQueued());
        $this->assertSame(['queued' => 0, 'skipped' => 0], $this->h->module->configAgent()->checkDrift($this->a, $dev));
        $this->assertSame(0, $this->h->module->configAgent()->sweep());
        $this->h->module->housekeeping()->run();
        $this->assertSame(0, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM endpoint_agent_jobs')['c']);
        $this->assertSame(0, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM security_config_job')['c']);
    }

    public function testStartQueuesOneSignedJobPerFileAndTheReportsCompleteTheDeployment(): void
    {
        $this->all();
        $dev = $this->device($this->a, 'a1');
        [$hash, $dep] = $this->deployment([$dev]);
        $this->assertSame([], $this->jobs('sec_config_apply'), 'a draft queues nothing');

        $this->start($dep);
        $jobs = $this->jobs('sec_config_apply');
        $this->assertCount(2, $jobs);
        $files = [];
        foreach ($jobs as $j) {
            $p = json_decode((string) $j['params_json'], true);
            $files[] = $p['file'];
            $this->assertSame(['clamav', 'linux', $hash, 1], [$p['provider'], $p['os'], $p['revision'], (int) $j['destructive']]);
            $this->assertSame($dev, (int) $j['device_id']);
            $this->assertSame($this->a, (int) $j['client_id']);
        }
        sort($files);
        $this->assertSame(self::FILES, $files);
        $this->assertSame('queued', $this->deviceState($dep, $dev), 'queued until the agent reports');
        $this->assertSame(2, (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM security_config_job WHERE kind = 'apply' AND deployment_id = ? AND client_id = ?", [$dep, $this->a])['c']);

        // calling it again (the scheduler's pass) queues nothing more
        $this->h->module->housekeeping()->run();
        $this->assertCount(2, $this->jobs('sec_config_apply'));
        $this->assertSame(0, $this->h->module->configAgent()->dispatchDeployment($this->a, $dep)['queued']);

        // the first report alone completes nothing; the last one does, from the finished-job listener
        $this->agentReports($dev, (string) $jobs[0]['job_id'], 'succeeded', $this->okReport(json_decode((string) $jobs[0]['params_json'], true)['file'], $hash));
        $this->assertSame('queued', $this->deviceState($dep, $dev));
        $this->agentReports($dev, (string) $jobs[1]['job_id'], 'succeeded', $this->okReport(json_decode((string) $jobs[1]['params_json'], true)['file'], $hash));
        $this->assertSame('successful', $this->deviceState($dep, $dev));
        $this->assertSame($hash, (string) $this->h->db->fetchOne('SELECT content_hash FROM security_config_applied WHERE device_id = ? AND client_id = ?', [$dev, $this->a])['content_hash']);
        $this->assertSame(0, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM security_config_job WHERE applied_at IS NULL')['c']);
        [$s, $d] = $this->call('GET', ['security_config', 'deployments', (string) $dep], ['client_id' => (string) $this->a]);
        $this->assertSame([200, 'successful'], [$s, $d['state']]);
    }

    public function testAFailedFileFailsTheDeviceAndRetryQueuesNewJobs(): void
    {
        $this->all();
        $dev = $this->device($this->a, 'a1');
        [$hash, $dep] = $this->deployment([$dev]);
        $this->start($dep);
        $byFile = [];
        foreach ($this->jobs('sec_config_apply') as $j) {
            $byFile[(string) json_decode((string) $j['params_json'], true)['file']] = $j;
        }
        [$j1, $j2] = [$byFile['clamd.conf'], $byFile['freshclam.conf']];
        $fail = (string) json_encode(['v' => 1, 'ok' => false, 'file' => 'clamd.conf', 'states' => ['downloading', 'validating', 'failed'], 'detail' => 'clamd -t refused the file', 'rolled_back' => false]);
        $this->agentReports($dev, (string) $j1['job_id'], 'failed', $fail);
        // the second job never answers: it expires; that finishes the batch (the sweep of the scheduler applies it)
        $this->h->db->execute("UPDATE endpoint_agent_jobs SET state = 'expired', finished_at = ? WHERE job_id = ?", [gmdate('Y-m-d H:i:s'), $j2['job_id']]);
        $this->assertSame('queued', $this->deviceState($dep, $dev));
        $out = $this->h->module->housekeeping()->run();
        $this->assertSame(1, $out['security_config_applied'] ?? null);
        $this->assertSame('failed', $this->deviceState($dep, $dev));
        $this->assertStringContainsString('clamd -t refused', (string) $this->h->db->fetchOne('SELECT error FROM security_config_deployment_device WHERE deployment_id = ?', [$dep])['error']);

        // retry: the device is queued again and gets a new pair of jobs (the old batch is applied)
        $this->start($dep, 'retry', ['device_id' => $dev]);
        $this->assertCount(4, $this->jobs('sec_config_apply'));
        $this->assertSame('queued', $this->deviceState($dep, $dev));
    }

    public function testCancelCancelsTheJobsNoAgentHasFetched(): void
    {
        $this->all();
        $dev = $this->device($this->a, 'a1');
        [, $dep] = $this->deployment([$dev]);
        $this->start($dep);
        $this->start($dep, 'cancel');
        foreach ($this->jobs('sec_config_apply') as $j) {
            $this->assertSame('cancelled', $j['state']);
        }
        $this->assertSame(0, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM security_config_job WHERE applied_at IS NULL')['c']);
        $this->assertSame('canceled', $this->deviceState($dep, $dev));
        $this->h->module->housekeeping()->run();
        $this->assertCount(2, $this->jobs('sec_config_apply'), 'nothing is queued for a canceled deployment');
    }

    public function testTestWaveFirstThenPromoteQueuesTheRest(): void
    {
        $this->all();
        $d1 = $this->device($this->a, 'a1');
        $d2 = $this->device($this->a, 'a2', os: 'windows');
        [$hash, $dep] = $this->deployment([$d1, $d2], [$d1]);
        $this->start($dep);
        $this->assertCount(2, $this->jobs('sec_config_apply', $d1));
        $this->assertSame([], $this->jobs('sec_config_apply', $d2), 'the main wave waits for the test wave');
        foreach ($this->jobs('sec_config_apply', $d1) as $j) {
            $this->agentReports($d1, (string) $j['job_id'], 'succeeded', $this->okReport((string) json_decode((string) $j['params_json'], true)['file'], $hash));
        }
        $this->assertSame('successful', $this->deviceState($dep, $d1));
        $this->start($dep, 'promote');
        $jobs = $this->jobs('sec_config_apply', $d2);
        $this->assertCount(2, $jobs);
        $this->assertSame('windows', json_decode((string) $jobs[0]['params_json'], true)['os']);
    }

    public function testADeviceTheAgentCannotServeFailsAndASwitchOffDefers(): void
    {
        $this->all();
        $old = $this->device($this->a, 'old', ['clamav:status']);   // an agent that has not got the configuration jobs yet
        [, $dep] = $this->deployment([$old]);
        $this->start($dep);
        $this->assertSame('failed', $this->deviceState($dep, $old));
        $this->assertStringContainsString('does not support', (string) $this->h->db->fetchOne('SELECT error FROM security_config_deployment_device WHERE deployment_id = ?', [$dep])['error']);
        $this->assertSame([], $this->jobs('sec_config_apply'));
        $this->assertSame(0, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM security_config_job')['c'], 'a refused job leaves no ledger row');

        // the jobs switch off: the device stays queued and is served when it is back on
        $dev = $this->device($this->a, 'a1');
        [, $dep2] = $this->deployment([$dev], [], 'Second');
        $this->on(['jobs' => false, 'security_config' => true, 'security_providers' => true, 'clamav' => true, 'config_management' => true]);
        $this->start($dep2);
        $this->assertSame('queued', $this->deviceState($dep2, $dev));
        $this->assertSame([], $this->jobs('sec_config_apply'));
        $this->all();
        $out = $this->h->module->housekeeping()->run();
        $this->assertSame(1, $out['security_config_dispatched'] ?? null);
        $this->assertCount(2, $this->jobs('sec_config_apply', $dev));
    }

    public function testASettingsOnlyProfileSendsOnlyTheFileThatHasSettings(): void
    {
        $this->all();
        $dev = $this->device($this->a, 'a1');
        [$hash, $dep] = $this->deployment([$dev], [], 'ClamdOnly', '{"clamd.MaxThreads": 8}');
        $this->start($dep);
        $jobs = $this->jobs('sec_config_apply');
        $this->assertCount(1, $jobs, 'no header-only freshclam.conf');
        $p = json_decode((string) $jobs[0]['params_json'], true);
        $this->assertSame('clamd.conf', $p['file']);
        $this->assertSame('User', $p['preserve'], 'the privilege-dropping directive on the device is kept');
        $this->agentReports($dev, (string) $jobs[0]['job_id'], 'succeeded', $this->okReport('clamd.conf', $hash));
        $this->assertSame('successful', $this->deviceState($dep, $dev));

        // the drift check asks for the managed file only
        $this->assertSame(1, $this->h->module->configAgent()->checkDrift($this->a, $dev)['queued']);
        $this->assertCount(1, $this->jobs('sec_config_hash', $dev));
    }

    public function testEachFileKeepsItsOwnPrivilegeDropDirective(): void
    {
        $this->all();
        $dev = $this->device($this->a, 'a1');
        [, $dep] = $this->deployment([$dev]);
        $this->start($dep);
        $by = [];
        foreach ($this->jobs('sec_config_apply') as $j) {
            $p = json_decode((string) $j['params_json'], true);
            $by[$p['file']] = $p['preserve'] ?? null;
        }
        ksort($by);
        $this->assertSame(['clamd.conf' => 'User', 'freshclam.conf' => 'DatabaseOwner'], $by);
    }

    public function testAnAgentThatCannotKeepThePrivilegeDropIsNotSentALinuxFile(): void
    {
        $this->all();
        $dev = $this->device($this->a, 'old', ['securitycfg:apply', 'securitycfg:hash']);
        [, $dep] = $this->deployment([$dev]);
        $this->start($dep);
        $this->assertSame('failed', $this->deviceState($dep, $dev));
        $this->assertStringContainsString('privilege', (string) $this->h->db->fetchOne('SELECT error FROM security_config_deployment_device WHERE deployment_id = ?', [$dep])['error']);
        $this->assertSame([], $this->jobs('sec_config_apply'), 'nothing was sent that could strip User');
    }

    public function testWindowsHasNoPrivilegeDropToKeep(): void
    {
        $this->all();
        $dev = $this->device($this->a, 'w1', ['securitycfg:apply', 'securitycfg:hash'], 'windows');
        [, $dep] = $this->deployment([$dev]);
        $this->start($dep);
        $jobs = $this->jobs('sec_config_apply');
        $this->assertCount(2, $jobs);
        $this->assertArrayNotHasKey('preserve', json_decode((string) $jobs[0]['params_json'], true));
    }

    public function testAProfileWithNoSettingsAtAllFailsTheDeviceWithAClearReason(): void
    {
        $this->all();
        $dev = $this->device($this->a, 'a1');
        [, $dep] = $this->deployment([$dev], [], 'Empty', '{}');
        $this->start($dep);
        $this->assertSame('failed', $this->deviceState($dep, $dev));
        $this->assertStringContainsString('no settings', (string) $this->h->db->fetchOne('SELECT error FROM security_config_deployment_device WHERE deployment_id = ?', [$dep])['error']);
        $this->assertSame([], $this->jobs('sec_config_apply'));
    }

    public function testRestPublishOutcomeTellsWhetherPublishingApproves(): void
    {
        $this->all();
        [, $p] = $this->call('POST', ['security_config', 'profiles'], [], ['client_id' => $this->a, 'provider' => 'clamav', 'name' => 'O', 'format' => 'json', 'layer' => 'client', 'body' => self::BODY]);
        [$s, $o] = $this->call('GET', ['security_config', 'profiles', (string) $p['id'], 'publish_outcome'], ['client_id' => (string) $this->a]);
        $this->assertSame([200, 'not_required', false], [$s, $o['outcome'], $o['approves_by_publishing']], 'the super admin wrote it');
    }

    public function testRestPublishTakesTheHashAndRefusesAStaleOne(): void
    {
        $this->all();
        [$s, $p] = $this->call('POST', ['security_config', 'profiles'], [], ['client_id' => $this->a, 'provider' => 'clamav', 'name' => 'H', 'format' => 'json', 'layer' => 'client', 'body' => self::BODY]);
        $this->assertSame(201, $s);
        [$s, $r] = $this->call('POST', ['security_config', 'profiles', (string) $p['id'], 'publish'], [], ['client_id' => $this->a, 'content_hash' => str_repeat('0', 64)]);
        $this->assertSame([409, 'conflict'], [$s, $r['code']]);
        [$s] = $this->call('POST', ['security_config', 'profiles', (string) $p['id'], 'publish'], [], ['client_id' => $this->a, 'content_hash' => 'nope']);
        $this->assertSame(422, $s);
        [$s, $r] = $this->call('POST', ['security_config', 'profiles', (string) $p['id'], 'publish'], [], ['client_id' => $this->a, 'content_hash' => \RivetCore\Security\Config\ConfigRevision::hashOf('clamav', 1, \RivetCore\Security\Config\ConfigFormat::Json, self::BODY)]);
        $this->assertSame(201, $s, json_encode($r));
    }

    public function testRestDeploymentRefusesADeviceTheLayerDoesNotReach(): void
    {
        $this->all();
        $d1 = $this->device($this->a, 'a1');
        $d2 = $this->device($this->a, 'a2');
        [$s, $p] = $this->call('POST', ['security_config', 'profiles'], [], ['client_id' => $this->a, 'provider' => 'clamav', 'name' => 'Dev', 'format' => 'json', 'layer' => 'device', 'layer_ref' => (string) $d1, 'body' => self::BODY]);
        $this->assertSame(201, $s, json_encode($p));
        [, $rev] = $this->call('POST', ['security_config', 'profiles', (string) $p['id'], 'publish'], [], ['client_id' => $this->a]);
        [$s] = $this->call('POST', ['security_config', 'deployments'], [], ['client_id' => $this->a, 'revision_id' => $rev['id'], 'device_ids' => [$d1, $d2]]);
        $this->assertSame(422, $s);
        [$s] = $this->call('POST', ['security_config', 'deployments'], [], ['client_id' => $this->a, 'revision_id' => $rev['id'], 'device_ids' => [$d1]]);
        $this->assertSame(201, $s);

        // a site layer is checked against the device's site (location)
        [$s, $p] = $this->call('POST', ['security_config', 'profiles'], [], ['client_id' => $this->a, 'provider' => 'clamav', 'name' => 'Site', 'format' => 'json', 'layer' => 'site', 'layer_ref' => '41', 'body' => self::BODY]);
        [, $rev] = $this->call('POST', ['security_config', 'profiles', (string) $p['id'], 'publish'], [], ['client_id' => $this->a]);
        $this->h->db->execute('UPDATE endpoint_agent_devices SET location_id = 41 WHERE device_id = ?', [$d1]);
        [$s] = $this->call('POST', ['security_config', 'deployments'], [], ['client_id' => $this->a, 'revision_id' => $rev['id'], 'device_ids' => [$d1, $d2]]);
        $this->assertSame(422, $s);
        [$s] = $this->call('POST', ['security_config', 'deployments'], [], ['client_id' => $this->a, 'revision_id' => $rev['id'], 'device_ids' => [$d1]]);
        $this->assertSame(201, $s);
    }

    public function testAKeyThatRendersNoLineDoesNotSendItsFile(): void
    {
        $this->all();
        $dev = $this->device($this->a, 'a1');
        [, $dep] = $this->deployment([$dev], [], 'EmptyList', '{"clamd.MaxThreads": 8, "freshclam.PrivateMirror": []}');
        $this->start($dep);
        $files = array_map(static fn (array $j): string => json_decode((string) $j['params_json'], true)['file'], $this->jobs('sec_config_apply'));
        $this->assertSame(['clamd.conf'], $files);

        $w = $this->device($this->a, 'w1', ['securitycfg:apply', 'securitycfg:hash'], 'windows');
        [, $dep2] = $this->deployment([$w], [], 'WinSocket', '{"clamd.LocalSocket": "/run/clamav/clamd.ctl"}');
        $this->start($dep2);
        $this->assertSame('failed', $this->deviceState($dep2, $w));
        $this->assertSame([], $this->jobs('sec_config_apply', $w), 'a header-only file is never sent');
    }

    public function testADeviceThatMovedAfterTheDeploymentWasMadeGetsNothingAndAReason(): void
    {
        $this->all();
        $dev = $this->device($this->a, 'a1');
        $this->h->db->execute('UPDATE endpoint_agent_devices SET location_id = 41 WHERE device_id = ?', [$dev]);
        [$s, $p] = $this->call('POST', ['security_config', 'profiles'], [], ['client_id' => $this->a, 'provider' => 'clamav', 'name' => 'Site', 'format' => 'json', 'layer' => 'site', 'layer_ref' => '41', 'body' => self::BODY]);
        $this->assertSame(201, $s, json_encode($p));
        [, $rev] = $this->call('POST', ['security_config', 'profiles', (string) $p['id'], 'publish'], [], ['client_id' => $this->a]);
        [$s, $d] = $this->call('POST', ['security_config', 'deployments'], [], ['client_id' => $this->a, 'revision_id' => $rev['id'], 'device_ids' => [$dev]]);
        $this->assertSame(201, $s, json_encode($d));
        $this->h->db->execute('UPDATE endpoint_agent_devices SET location_id = 42 WHERE device_id = ?', [$dev]);   // moved to another site
        $this->start((int) $d['id']);
        $this->assertSame('failed', $this->deviceState((int) $d['id'], $dev));
        $this->assertStringContainsString('no longer reached', (string) $this->h->db->fetchOne('SELECT error FROM security_config_deployment_device WHERE deployment_id = ?', [$d['id']])['error']);
        $this->assertSame([], $this->jobs('sec_config_apply'));
    }

    public function testDriftChecksQueueHashJobsAndTheirReportsOpenOrCloseDrift(): void
    {
        $this->all();
        $dev = $this->device($this->a, 'a1');
        [$hash, $dep] = $this->deployment([$dev]);
        $this->start($dep);
        foreach ($this->jobs('sec_config_apply') as $j) {
            $this->agentReports($dev, (string) $j['job_id'], 'succeeded', $this->okReport((string) json_decode((string) $j['params_json'], true)['file'], $hash));
        }
        $this->assertSame('successful', $this->deviceState($dep, $dev));

        // the scheduler's slot: a check every six hours, once
        $out = $this->h->module->housekeeping()->run();
        $this->assertSame(1, $out['security_config_drift_checks'] ?? null);
        $this->assertArrayNotHasKey('security_config_drift_checks', $this->h->module->housekeeping()->run());
        $hashJobs = $this->jobs('sec_config_hash');
        $this->assertCount(2, $hashJobs);
        $this->assertSame(['provider', 'file', 'os'], array_keys(json_decode((string) $hashJobs[0]['params_json'], true)));
        $this->assertSame(['queued' => 0, 'skipped' => 1], $this->h->module->configAgent()->checkDrift($this->a, $dev), 'an unfinished check is not queued twice');

        $good = static fn (string $f, string $h): string => (string) json_encode(['v' => 1, 'ok' => true, 'file' => $f, 'states' => [], 'effective_hash' => $h, 'present' => true, 'healthy' => true, 'rolled_back' => false]);
        foreach ($hashJobs as $j) {
            $this->agentReports($dev, (string) $j['job_id'], 'succeeded', $good((string) json_decode((string) $j['params_json'], true)['file'], $hash));
        }
        $this->assertSame(0, (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM security_config_drift WHERE status = 'open'")['c']);

        // a second check: one file was edited by hand
        $this->assertSame(1, $this->h->module->configAgent()->checkDrift($this->a, $dev)['queued']);
        $seen = array_column($hashJobs, 'job_id');
        $second = array_values(array_filter($this->jobs('sec_config_hash'), static fn (array $j): bool => !in_array($j['job_id'], $seen, true)));
        $this->assertCount(2, $second);
        foreach ($second as $j) {
            $file = (string) json_decode((string) $j['params_json'], true)['file'];
            $this->agentReports($dev, (string) $j['job_id'], 'succeeded', $good($file, $file === 'clamd.conf' ? str_repeat('a', 64) : $hash));
        }
        $this->assertSame(1, (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM security_config_drift WHERE status = 'open' AND client_id = ?", [$this->a])['c']);
        [$s, $d] = $this->call('GET', ['security_config', 'drift'], ['client_id' => (string) $this->a]);
        $this->assertSame([200, 1], [$s, count($d['items'])]);

        // a check the device never answered says nothing: the drift stays as it was and is not invented
        $this->h->db->execute("UPDATE security_config_job SET applied_at = ? WHERE kind = 'hash'", [gmdate('Y-m-d H:i:s')]);
        $this->assertSame(1, $this->h->module->configAgent()->checkDrift($this->a, $dev)['queued']);
        $seen = array_merge($seen, array_column($second, 'job_id'));
        $third = array_values(array_filter($this->jobs('sec_config_hash'), static fn (array $j): bool => !in_array($j['job_id'], $seen, true)));
        $this->assertCount(2, $third);
        foreach ($third as $j) {
            $this->h->db->execute("UPDATE endpoint_agent_jobs SET state = 'expired', finished_at = ? WHERE job_id = ?", [gmdate('Y-m-d H:i:s'), $j['job_id']]);
        }
        $this->assertSame(1, $this->h->module->configAgent()->sweep());
        $this->assertSame(1, (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM security_config_drift WHERE status = 'open'")['c']);
    }

    public function testAnotherClientsDeviceAndJobsAreNeverTouched(): void
    {
        $this->all();
        $devA = $this->device($this->a, 'a1');
        $devB = $this->device($this->b, 'b1');
        [$hash, $dep] = $this->deployment([$devA]);
        $this->start($dep);
        $this->assertSame([], $this->jobs('sec_config_apply', $devB));
        // a device of client B reporting a job id of client A's batch is not ours to apply
        $job = $this->jobs('sec_config_apply', $devA)[0];
        $devRowB = (array) $this->h->module->devices()->find($devB);
        $this->assertFalse($this->h->module->configAgent()->onJobFinished($devRowB, (string) $job['job_id'], 'sec_config_apply', 'succeeded'));
        $this->assertSame(0, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM security_config_job WHERE finished_at IS NOT NULL')['c']);
        // dispatch with the wrong client is a no-op
        $this->assertSame(['queued' => 0, 'failed' => 0, 'deferred' => 0, 'pending' => 0], $this->h->module->configAgent()->dispatchDeployment($this->b, $dep));
        $this->assertNotSame('', $hash);
    }
}
