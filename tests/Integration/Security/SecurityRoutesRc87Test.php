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
use RivetCore\Security\HealthStatus;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityDeviceState;
use RivetCore\Security\SecurityFinding;
use RivetCore\Security\Severity;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\RmmHarness;

/**
 * Quarantine from a finding, ClamAV job history and the per-client device state list, through the real technician API against a scratch database (skipped
 * without one): switch off 404, tenant isolation, ability denial, paging, filters and the rule that the path is the finding's own.
 */
final class SecurityRoutesRc87Test extends TestCase
{
    private const TECH = 2;
    private const VIEWER = 4;
    private const SCOPED = 5;
    private const NOBODY = 6;

    private RmmHarness $h;
    private int $a;
    private int $b;

    protected function setUp(): void
    {
        if (!getenv('RIVETCORE_TEST_DB_NAME') || !str_contains((string) getenv('RIVETCORE_TEST_DB_NAME'), 'scratch')) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME (a scratch database) not set.');
        }
        $view = [RmmAbility::DEVICE_VIEW, SecurityAbility::VIEW];
        $policy = new AllowUsersPolicy([
            self::TECH => [...$view, SecurityAbility::MANAGE],
            self::VIEWER => $view,
            self::SCOPED => [...$view, SecurityAbility::MANAGE],
            self::NOBODY => [],
        ]);
        $this->h = new RmmHarness(options: ['security_envelope' => new Envelope(KeyRing::single(random_bytes(32), 'k1'))], policy: $policy);
        (new MigrationRunner($this->h->db, CoreMigrations::all(), $this->h->clock))->run();
        foreach (['security_integration', 'security_finding', 'security_device_state', 'security_provider_health', 'clamav_job', 'clamav_quarantine'] as $t) {
            $this->h->mysqli->query("DELETE FROM `$t`");
        }
        $this->h->enable();
        $this->a = $this->h->clientA;
        $this->b = $this->h->clientB;
        $this->h->tenancy->restrictUser(self::SCOPED, [$this->a]);
    }

    protected function tearDown(): void
    {
        RmmHarness::closeAll();
    }

    /** @param array<string,bool> $f */
    private function on(array $f): void
    {
        $this->h->module->settings()->set(['features_json' => json_encode($f + ['jobs' => true])]);
    }

    private function all(): void
    {
        $this->on(['security_config' => true, 'security_providers' => true, 'clamav' => true]);
    }

    /**
     * @param list<string> $seg
     * @param array<string,string> $query
     * @param array<string,mixed>|null $body
     * @return array{0:int,1:array<string,mixed>}
     */
    private function call(int $user, string $method, array $seg, array $query = [], ?array $body = null): array
    {
        $stream = null;
        if ($body !== null) {
            $stream = fopen('php://memory', 'w+');
            fwrite($stream, (string) json_encode($body));
            rewind($stream);
        }
        $req = new RmmRequest($method, 'endpoint_devices', $seg, $query, [], '127.0.0.1', null, true, null, $stream);
        $res = $this->h->module->technicianApi()->handle($req, new RmmPrincipal($user, 'u' . $user));
        $json = json_decode($res->body, true);

        return [$res->status, is_array($json) ? $json : []];
    }

    private function device(int $client, string $host): int
    {
        static $n = 0;
        ++$n;
        $this->h->db->execute("INSERT INTO endpoint_agent_devices (install_id, hostname, os, client_id, link_state, last_ip, first_seen_at) VALUES (?, ?, 'linux', ?, 'linked', '10.0.0.5', ?)", [sprintf('00000000-0000-4000-8000-%012d', $n + 8700), $host, $client, gmdate('Y-m-d H:i:s')]);
        $id = (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
        $this->h->db->execute('INSERT INTO rmm_device_state (device_id, platform, capabilities_json) VALUES (?, ?, ?)', [$id, 'linux', json_encode(['clamav:status', 'clamav:scan', 'clamav:quarantine', 'clamav:verified'])]);

        return $id;
    }

    /** A ClamAV finding exactly as ClamAvService::applyScan() stores it. */
    private function clamFinding(int $client, int $device, string $path, string $threat = 'Eicar-Test-Signature', ?string $title = null): int
    {
        return $this->h->module->securityFindings()->record(new SecurityFinding('clamav', $client, $device, Severity::High, 'malware', $title ?? ($threat . ' in ' . $path), '', new \DateTimeImmutable(), new \DateTimeImmutable(), 'ca:' . sha1($device . '|' . $path . '|' . $threat)));
    }

    private function state(int $client, int $device, string $provider, HealthStatus $h, ?string $version = '1.4.1'): void
    {
        $this->h->module->securityDeviceStates()->record(new SecurityDeviceState($provider, $client, $device, $version, $h, new \DateTimeImmutable('-1 hour'), null, new \DateTimeImmutable()));
    }

    public function testSwitchesOffAre404(): void
    {
        $this->on([]);
        $dev = $this->device($this->a, 'a1');
        $q = ['client_id' => (string) $this->a];
        foreach ([['POST', ['clamav', 'findings', '1', 'quarantine']], ['GET', ['clamav', 'scans']], ['GET', ['security_state', 'devices']]] as [$m, $seg]) {
            foreach ([self::TECH, self::NOBODY] as $u) {
                [$s, $j] = $this->call($u, $m, $seg, $q, $m === 'POST' ? ['client_id' => $this->a] : null);
                $this->assertSame([404, 'disabled'], [$s, $j['code'] ?? null], "$m " . implode('/', $seg));
            }
        }
        // security_providers on, clamav off: the state list answers, the two ClamAV routes do not
        $this->on(['security_config' => true, 'security_providers' => true]);
        $this->assertSame(200, $this->call(self::TECH, 'GET', ['security_state', 'devices'], $q)[0]);
        $this->assertSame(404, $this->call(self::TECH, 'GET', ['clamav', 'scans'], $q)[0]);
        $f = $this->clamFinding($this->a, $dev, '/data/e.com');
        $this->assertSame(404, $this->call(self::TECH, 'POST', ['clamav', 'findings', (string) $f, 'quarantine'], [], ['client_id' => $this->a])[0]);
        $this->assertSame(0, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM endpoint_agent_jobs')['c']);
    }

    public function testQuarantineFromFindingUsesTheStoredPathOnly(): void
    {
        $this->all();
        $dev = $this->device($this->a, 'a1');
        $devB = $this->device($this->b, 'b1');
        $f = $this->clamFinding($this->a, $dev, '/data/my in dir/e.com', 'Win.Test.EICAR_HDB-1');
        $fB = $this->clamFinding($this->b, $devB, '/data/b.com');

        [$s, $j] = $this->call(self::TECH, 'POST', ['clamav', 'findings', (string) $f, 'quarantine'], [], ['client_id' => $this->a]);
        $this->assertSame([202, null], [$s, $j['skipped']], json_encode($j));
        $row = $this->h->db->fetchOne('SELECT type, params_json FROM endpoint_agent_jobs WHERE job_id = ?', [$j['job_id']]);
        $this->assertSame('clamav_quarantine', $row['type']);
        $this->assertSame(['action' => 'quarantine', 'path' => '/data/my in dir/e.com', 'threat' => 'Win.Test.EICAR_HDB-1'], json_decode((string) $row['params_json'], true));
        $led = $this->h->db->fetchOne('SELECT intent, ref_id FROM clamav_job WHERE job_id = ?', [$j['job_id']]);
        $this->assertSame(['quarantine', $f], [$led['intent'], (int) $led['ref_id']]);

        // a path (or anything else) in the body is refused, nothing is queued
        $before = (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM endpoint_agent_jobs')['c'];
        foreach (['path', 'threat', 'original_path'] as $k) {
            $this->assertSame(422, $this->call(self::TECH, 'POST', ['clamav', 'findings', (string) $f, 'quarantine'], [], ['client_id' => $this->a, $k => '/etc/shadow'])[0], $k);
        }
        // a finding whose stored title no longer proves its path (cut short, edited, relative) is refused
        $cut = $this->clamFinding($this->a, $dev, '/data/x.com', 'T', 'T in /data/x.co');
        $this->h->db->execute('UPDATE security_finding SET external_id = ? WHERE id = ?', ['ca:' . sha1('nope'), $cut]);
        $this->assertSame(422, $this->call(self::TECH, 'POST', ['clamav', 'findings', (string) $cut, 'quarantine'], [], ['client_id' => $this->a])[0]);
        $rel = $this->clamFinding($this->a, $dev, 'relative/x.com');
        $this->assertSame(422, $this->call(self::TECH, 'POST', ['clamav', 'findings', (string) $rel, 'quarantine'], [], ['client_id' => $this->a])[0]);
        $dots = $this->clamFinding($this->a, $dev, '/data/../etc/passwd');
        $this->assertSame(422, $this->call(self::TECH, 'POST', ['clamav', 'findings', (string) $dots, 'quarantine'], [], ['client_id' => $this->a])[0]);
        // another provider's finding is not quarantinable
        $w = $this->h->module->securityFindings()->record(new SecurityFinding('wazuh', $this->a, $dev, Severity::High, 'vuln', 'X in /data/y', '', new \DateTimeImmutable(), new \DateTimeImmutable(), 'w1'));
        $this->assertSame(422, $this->call(self::TECH, 'POST', ['clamav', 'findings', (string) $w, 'quarantine'], [], ['client_id' => $this->a])[0]);
        $this->assertSame($before, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM endpoint_agent_jobs')['c'], 'none of the refusals queued a job');

        // a resolved finding is a conflict; an unknown one is 404
        $this->h->db->execute("UPDATE security_finding SET status = 'resolved' WHERE id = ?", [$f]);
        $this->assertSame(409, $this->call(self::TECH, 'POST', ['clamav', 'findings', (string) $f, 'quarantine'], [], ['client_id' => $this->a])[0]);
        $this->assertSame(404, $this->call(self::TECH, 'POST', ['clamav', 'findings', '999999', 'quarantine'], [], ['client_id' => $this->a])[0]);

        // tenant isolation and abilities
        $this->assertSame(404, $this->call(self::SCOPED, 'POST', ['clamav', 'findings', (string) $fB, 'quarantine'], [], ['client_id' => $this->b])[0], 'client outside scope');
        $this->assertSame(404, $this->call(self::TECH, 'POST', ['clamav', 'findings', (string) $fB, 'quarantine'], [], ['client_id' => $this->a])[0], 'finding of client B asked through A');
        $this->assertSame(403, $this->call(self::VIEWER, 'POST', ['clamav', 'findings', (string) $f, 'quarantine'], [], ['client_id' => $this->a])[0]);
        $this->assertSame(403, $this->call(self::NOBODY, 'POST', ['clamav', 'findings', (string) $f, 'quarantine'], [], ['client_id' => $this->a])[0]);
        $this->assertSame(422, $this->call(self::TECH, 'POST', ['clamav', 'findings', (string) $f, 'quarantine'])[0], 'client_id is required');
        $this->assertSame(405, $this->call(self::TECH, 'GET', ['clamav', 'findings', (string) $f, 'quarantine'])[0]);
    }

    public function testScanHistoryIsPagedFilteredAndTenantScoped(): void
    {
        $this->all();
        $d1 = $this->device($this->a, 'a1');
        $d2 = $this->device($this->a, 'a2');
        $dB = $this->device($this->b, 'b1');
        $jobs = [];
        $d3 = $this->device($this->a, 'a3');
        foreach ([[$d1, 'a'], [$d3, 'b'], [$d2, 'c']] as [$d, $path]) {
            [$s, $j] = $this->call(self::TECH, 'POST', ['clamav', 'devices', (string) $d, 'scan'], [], ['paths' => ['/' . $path]]);
            $this->assertSame(202, $s);
            $jobs[] = (string) $j['job_id'];
        }
        [$s, $j] = $this->call(self::TECH, 'POST', ['clamav', 'devices', (string) $dB, 'scan'], [], ['paths' => ['/b']]);
        $jobB = (string) $j['job_id'];
        // distinct creation times so the order is known, and one finished scan with counts
        foreach ($jobs as $i => $id) {
            $this->h->db->execute('UPDATE clamav_job SET created_at = ? WHERE job_id = ?', [gmdate('Y-m-d H:i:s', time() - 100 + $i), $id]);
        }
        $this->h->db->execute("UPDATE endpoint_agent_jobs SET state = 'succeeded', started_at = ?, finished_at = ? WHERE job_id = ?", ['2026-12-16 10:00:00', '2026-12-16 10:01:00', $jobs[0]]);
        $this->h->db->execute("UPDATE clamav_job SET result = 'completed', scanned_files = 9, infected_files = 1, ended_at = '2026-12-16 10:01:00' WHERE job_id = ?", [$jobs[0]]);

        [$s, $r] = $this->call(self::VIEWER, 'GET', ['clamav', 'scans'], ['client_id' => (string) $this->a]);
        $this->assertSame(200, $s);
        $this->assertSame([3, 50, 0], [$r['total'], $r['limit'], $r['offset']]);
        $this->assertSame([$jobs[2], $jobs[1], $jobs[0]], array_column($r['items'], 'id'), 'newest first, never client B\'s job');
        $this->assertNotContains($jobB, array_column($r['items'], 'id'));
        $done = $r['items'][2];
        $this->assertSame(['scan', 'succeeded', 'completed', $d1, 9, 1, '2026-12-16T10:00:00Z', '2026-12-16T10:01:00Z', '9 files scanned, 1 infected'],
            [$done['kind'], $done['state'], $done['result'], $done['device_id'], $done['scanned_files'], $done['infected_files'], $done['started_at'], $done['finished_at'], $done['summary']]);
        $this->assertSame('queued', $r['items'][0]['state']);
        $this->assertNull($r['items'][0]['scanned_files']);
        // a scan whose scanner did not say how many files it looked at
        $this->h->db->execute('UPDATE clamav_job SET scanned_files = NULL WHERE job_id = ?', [$jobs[0]]);
        [, $r] = $this->call(self::VIEWER, 'GET', ['clamav', 'scans'], ['client_id' => (string) $this->a]);
        $this->assertSame([null, 1, 'number of files not reported, 1 infected'], [$r['items'][2]['scanned_files'], $r['items'][2]['infected_files'], $r['items'][2]['summary']]);

        // paging
        [, $p1] = $this->call(self::VIEWER, 'GET', ['clamav', 'scans'], ['client_id' => (string) $this->a, 'limit' => '2']);
        [, $p2] = $this->call(self::VIEWER, 'GET', ['clamav', 'scans'], ['client_id' => (string) $this->a, 'limit' => '2', 'offset' => '2']);
        $this->assertSame([3, 2, 1], [$p1['total'], count($p1['items']), count($p2['items'])]);
        $this->assertSame($jobs[0], $p2['items'][0]['id']);
        // filters
        [, $f1] = $this->call(self::VIEWER, 'GET', ['clamav', 'scans'], ['client_id' => (string) $this->a, 'device_id' => (string) $d2]);
        $this->assertSame([$jobs[2]], array_column($f1['items'], 'id'));
        [, $f2] = $this->call(self::VIEWER, 'GET', ['clamav', 'scans'], ['client_id' => (string) $this->a, 'state' => 'succeeded']);
        $this->assertSame([$jobs[0]], array_column($f2['items'], 'id'));
        [, $f3] = $this->call(self::VIEWER, 'GET', ['clamav', 'scans'], ['client_id' => (string) $this->a, 'device_id' => (string) $dB]);
        $this->assertSame([0, []], [$f3['total'], $f3['items']], 'a device of client B through client A lists nothing');
        [, $f4] = $this->call(self::VIEWER, 'GET', ['clamav', 'scans'], ['client_id' => (string) $this->a, 'kind' => 'status']);
        $this->assertSame(0, $f4['total']);
        foreach ([['limit' => '0'], ['limit' => '201'], ['offset' => '-1'], ['state' => 'bogus'], ['kind' => 'x'], ['device_id' => 'abc']] as $bad) {
            $this->assertSame(422, $this->call(self::VIEWER, 'GET', ['clamav', 'scans'], ['client_id' => (string) $this->a] + $bad)[0], json_encode($bad));
        }

        // scope and ability
        $this->assertSame(404, $this->call(self::SCOPED, 'GET', ['clamav', 'scans'], ['client_id' => (string) $this->b])[0]);
        $this->assertSame(403, $this->call(self::NOBODY, 'GET', ['clamav', 'scans'], ['client_id' => (string) $this->a])[0]);
        $this->assertSame(422, $this->call(self::VIEWER, 'GET', ['clamav', 'scans'])[0]);
        $this->assertSame(405, $this->call(self::VIEWER, 'POST', ['clamav', 'scans'], [], ['client_id' => $this->a])[0]);
    }

    public function testDeviceStateListPagedFilteredWithCoverage(): void
    {
        $this->all();
        $d1 = $this->device($this->a, 'a1');
        $d2 = $this->device($this->a, 'a2');
        $d3 = $this->device($this->a, 'a3');
        $dB = $this->device($this->b, 'b1');
        $this->state($this->a, $d1, 'clamav', HealthStatus::Ok);
        $this->state($this->a, $d2, 'clamav', HealthStatus::Down, null);
        $this->state($this->a, $d2, 'wazuh', HealthStatus::Ok, '4.9.0');
        $this->state($this->b, $dB, 'clamav', HealthStatus::Ok);

        [$s, $r] = $this->call(self::VIEWER, 'GET', ['security_state', 'devices'], ['client_id' => (string) $this->a]);
        $this->assertSame(200, $s, json_encode($r));
        $this->assertSame([3, 50, 0], [$r['total'], $r['limit'], $r['offset']]);
        $this->assertSame([['clamav', $d1], ['clamav', $d2], ['wazuh', $d2]], array_map(static fn (array $i): array => [$i['provider'], $i['device_id']], $r['items']));
        $first = $r['items'][0];
        $this->assertSame(['a1', '1.4.1', 'ok'], [$first['hostname'], $first['installed_version'], $first['service_health']]);
        $this->assertEqualsWithDelta(3600, $first['signatures_age_seconds'], 5);
        $this->assertNull($first['rules_updated_at']);
        $this->assertSame(['devices_total' => 3, 'devices_covered' => 1, 'devices_uncovered' => 2, 'percent' => 33.3, 'by_provider' => ['clamav' => 1, 'wazuh' => 0]], array_diff_key($r['coverage'], ['providers' => 1, 'hidden' => 1]), 'only a really installed provider covers a device; a Wazuh state row without an agent link does not');
        $this->assertSame(['installed_ok' => 1, 'installed_problem' => 0, 'not_installed' => 1, 'never_checked' => 1, 'unsupported' => 0], $r['coverage']['providers']['clamav']);
        $this->assertSame(['installed_ok' => 0, 'installed_problem' => 0, 'not_installed' => 3, 'never_checked' => 0, 'unsupported' => 0], $r['coverage']['providers']['wazuh']);

        [, $p] = $this->call(self::VIEWER, 'GET', ['security_state', 'devices'], ['client_id' => (string) $this->a, 'provider' => 'clamav']);
        $this->assertSame(2, $p['total']);
        [, $h] = $this->call(self::VIEWER, 'GET', ['security_state', 'devices'], ['client_id' => (string) $this->a, 'health' => 'down']);
        $this->assertSame([$d2], array_column($h['items'], 'device_id'));
        [, $pg] = $this->call(self::VIEWER, 'GET', ['security_state', 'devices'], ['client_id' => (string) $this->a, 'limit' => '1', 'offset' => '2']);
        $this->assertSame([3, 'wazuh'], [$pg['total'], $pg['items'][0]['provider']]);
        foreach ([['health' => 'sick'], ['limit' => '0'], ['provider' => 'Bad Provider!']] as $bad) {
            $this->assertSame(422, $this->call(self::VIEWER, 'GET', ['security_state', 'devices'], ['client_id' => (string) $this->a] + $bad)[0], json_encode($bad));
        }

        // client B's rows never show for client A, and the scoped user cannot ask for B
        $this->assertNotContains($dB, array_column($r['items'], 'device_id'));
        $this->assertSame(404, $this->call(self::SCOPED, 'GET', ['security_state', 'devices'], ['client_id' => (string) $this->b])[0]);
        $this->assertSame(403, $this->call(self::NOBODY, 'GET', ['security_state', 'devices'], ['client_id' => (string) $this->a])[0]);
        $this->assertSame(422, $this->call(self::VIEWER, 'GET', ['security_state', 'devices'])[0]);
        $this->assertSame(405, $this->call(self::VIEWER, 'POST', ['security_state', 'devices'], [], ['client_id' => $this->a])[0]);
        $this->assertSame(404, $this->call(self::VIEWER, 'GET', ['security_state', 'other'], ['client_id' => (string) $this->a])[0]);
        // the single-device route is unchanged
        $this->assertSame(200, $this->call(self::VIEWER, 'GET', ['security_state'], ['client_id' => (string) $this->a, 'device_id' => (string) $d1])[0]);
    }
}
