<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Support\AgentOs;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\ArrayPsrCache;
use RivetCore\Tests\Support\MutableClock;
use RivetCore\Tests\Support\RmmHarness;
use RivetCore\Tests\Support\RmmTestCase;

/** The download reads releases uncached, "why is this device (not) offered an update" and "push this version to this device". */
final class AgentUpdatePushTest extends RmmTestCase
{
    private int $lin = 0;
    private string $linTok = '';
    private int $win = 0;
    private ?MutableClock $clock = null;
    private ?ArrayPsrCache $psr = null;

    protected function makeHarness(): RmmHarness
    {
        $this->clock = new MutableClock();
        $this->psr = new ArrayPsrCache($this->clock);

        $policy = new AllowUsersPolicy([1 => true, 16 => true, 12 => [RmmAbility::DEVICE_VIEW]]);

        return new RmmHarness($this->clock, null, ['allow_linux' => true, 'cache' => $this->psr], false, null, $policy);
    }

    protected function setUp(): void
    {
        parent::setUp();
        AgentOs::forget();
        $this->h->module->settings()->set(['service_url' => 'https://rmm.example.test']);
        $tok = $this->h->token(null, 24, 20);
        [, , $l] = $this->h->enroll($tok, $this->h::device(['serial' => 'L-1', 'os' => 'linux', 'os_version' => 'Debian 12', 'hostname' => 'pve1', 'agent_version' => '0.9.6']));
        [, , $w] = $this->h->enroll($tok, $this->h::device(['serial' => 'W-1', 'agent_version' => '0.9.6']));
        $this->lin = (int) $l['device_id'];
        $this->linTok = $l['device_token'];
        $this->win = (int) $w['device_id'];
    }

    private function dev(int $id): array
    {
        return $this->h->module->devices()->find($id) ?? [];
    }

    private function u(): \RivetCore\Rmm\Update\UpdateService
    {
        return $this->h->module->updates();
    }

    /** a linux release whose rollout bucket for the test device is NOT inside $pct */
    private function pctOutside(string $version): int
    {
        $b = \RivetCore\Rmm\Update\UpdateService::bucket($this->lin, $version);

        return $b; // pct = bucket means "bucket < pct" is false
    }

    public function testADownloadSeesTheReleaseTableNotAStaleCache(): void
    {
        $bin = $this->h->publishBinary('0.9.7', 'amd64', 8192, false, 'stable', 0, '0.0.0', 'linux');
        $dev = $this->dev($this->lin);
        $this->assertNull($this->u()->offeredRelease($dev), 'rollout 0: not offered (and the list is now cached)');
        // the administrator raises the percentage; this worker's cache has not heard (a write that did not invalidate)
        $this->h->q("UPDATE endpoint_agent_releases SET rollout_pct = 100 WHERE version = '0.9.7'");
        $this->assertNull($this->u()->offeredRelease($dev), 'the check-in path still reads the (stale) cache: unchanged behaviour');
        $this->assertNotNull($this->u()->offeredReleaseUncached($dev));
        $this->assertSame($bin['binary_id'], (int) ($this->u()->hostedBinaryFor($dev, 'amd64', '0.9.7', 'linux')['binary_id'] ?? 0), 'the download follows the table');
        [$c] = $this->h->call('GET', 'agent_update', null, $this->linTok, ['arch' => 'amd64', 'version' => '0.9.7', 'os' => 'linux']);
        $this->assertSame(200, $c);
        // and the other rules still hold on the download: a different version, a different arch
        [$c] = $this->h->call('GET', 'agent_update', null, $this->linTok, ['arch' => 'amd64', 'version' => '0.9.8', 'os' => 'linux']);
        $this->assertSame(404, $c);
        [$c] = $this->h->call('GET', 'agent_update', null, $this->linTok, ['arch' => 'arm64', 'version' => '0.9.7', 'os' => 'linux']);
        $this->assertSame(404, $c);
    }

    public function testDownloadStillRefusesAFailedVersionAndAWrongOs(): void
    {
        $this->h->publishBinary('0.9.7', 'amd64', 8192, false, 'stable', 100, '0.0.0', 'linux');
        $this->h->checkin($this->linTok, ['agent_version' => '0.9.6', 'update_result' => ['version' => '0.9.7', 'state' => 'failed', 'detail' => 'crash']]);
        [$c] = $this->h->call('GET', 'agent_update', null, $this->linTok, ['arch' => 'amd64', 'version' => '0.9.7', 'os' => 'linux']);
        $this->assertSame(404, $c);
    }

    public function testExplainOfferGivesAReasonForEachCase(): void
    {
        $u = $this->u();
        $dev = $this->dev($this->lin);
        $this->assertSame('no_build_for_os_arch', $u->explainOffer($dev)['reason'], 'nothing published');

        $this->h->publishBinary('0.9.7', 'amd64', 8192, false, 'stable', 100, '0.0.0', 'windows');
        $this->assertSame('no_build_for_os_arch', $u->explainOffer($dev)['reason'], 'only a Windows build');

        $b = $this->pctOutside('0.9.8');
        $this->h->publishBinary('0.9.8', 'amd64', 8192, false, 'stable', $b, '0.0.0', 'linux');
        $e = $u->explainOffer($dev);
        $this->assertSame(['outside_rollout', false, '0.9.8', $b, $b], [$e['reason'], $e['offered'], $e['version'], $e['bucket'], $e['rollout_pct']]);
        $this->assertStringContainsString("bucket $b", $e['message']);
        $this->assertCount(2, $e['candidates']);

        $this->h->q("UPDATE endpoint_agent_releases SET rollout_pct = 100 WHERE version = '0.9.8'");
        $this->h->module->updates()->releasesChanged();
        $e = $u->explainOffer($dev);
        $this->assertSame([true, 'ok', '0.9.8'], [$e['offered'], $e['reason'], $e['version']]);

        $this->h->q("UPDATE endpoint_agent_releases SET min_version = '0.9.7' WHERE version = '0.9.8'");
        $this->assertSame('below_min_version', $u->explainOffer($dev)['reason']);
        $this->h->q("UPDATE endpoint_agent_releases SET min_version = '0.0.0', ring = 'pilot' WHERE version = '0.9.8'");
        $this->assertSame('wrong_ring', $u->explainOffer($dev)['reason']);
        $this->h->q("UPDATE endpoint_agent_releases SET ring = 'stable' WHERE version = '0.9.8'");
        $this->h->q("UPDATE endpoint_agent_devices SET agent_version = '0.9.8' WHERE device_id = {$this->lin}");
        $this->assertSame('not_newer', $u->explainOffer($this->dev($this->lin))['reason']);
        $this->h->q("UPDATE endpoint_agent_devices SET agent_version = '0.9.6' WHERE device_id = {$this->lin}");

        $this->h->checkin($this->linTok, ['agent_version' => '0.9.6', 'update_result' => ['version' => '0.9.8', 'state' => 'failed', 'detail' => 'crash']]);
        $this->assertSame('version_marked_failed', $u->explainOffer($this->dev($this->lin))['reason']);
        $this->h->q('UPDATE endpoint_agent_devices SET update_state_json = NULL');

        $this->h->q("UPDATE endpoint_agent_binaries SET active = 0 WHERE version = '0.9.8'");
        $this->assertSame('no_binary_stored', $u->explainOffer($this->dev($this->lin))['reason']);
        $this->h->q("UPDATE endpoint_agent_binaries SET active = 1 WHERE version = '0.9.8'");

        $this->h->module->settings()->set(['service_url' => 'http://insecure.example.test']);
        $this->assertSame('no_https_service_url', $u->explainOffer($this->dev($this->lin))['reason']);
        $this->h->module->settings()->set(['service_url' => 'https://rmm.example.test']);

        $this->assertSame('ok', $u->explainOffer($this->dev($this->lin))['reason']);
    }

    public function testExplainOfferNamesTheFeatureSwitch(): void
    {
        $this->h->publishBinary('0.9.8', 'amd64', 8192, false, 'stable', 100, '0.0.0', 'linux');
        $this->assertSame([], $this->h->module->settings()->update(['features_json' => ['monitoring' => true, 'metrics' => true, 'jobs' => true, 'updates' => false]]));
        $e = $this->u()->explainOffer($this->dev($this->lin));
        $this->assertSame(['updates_feature_off', false], [$e['reason'], $e['offered']]);
        $this->assertSame('updates_feature_off', $this->u()->pushUpdate($this->dev($this->lin), '0.9.8')['code']);
    }

    public function testOfferedReleaseIsUnchangedByTheRefactor(): void
    {
        $this->h->publishBinary('0.9.7', 'amd64', 8192, false, 'stable', 100, '0.0.0', 'linux');
        $this->h->publishBinary('0.9.9', 'amd64', 8192, false, 'stable', 100, '0.0.0', 'linux');
        $this->assertSame('0.9.9', $this->u()->offeredRelease($this->dev($this->lin))['version']);
        $this->assertSame('0.9.9', $this->u()->manifestFor($this->dev($this->lin))['version']);
    }

    public function testPushForcesAVersionPastRingRolloutAndFailureMark(): void
    {
        $this->h->publishBinary('0.9.7', 'amd64', 8192, false, 'pilot', 0, '0.0.0', 'linux');   // pilot ring, 0 percent
        $this->h->checkin($this->linTok, ['agent_version' => '0.9.6', 'update_result' => ['version' => '0.9.7', 'state' => 'failed', 'detail' => 'HTTP 404']]);
        $this->assertNull($this->u()->offeredReleaseUncached($this->dev($this->lin)));
        $r = $this->u()->pushUpdate($this->dev($this->lin), '0.9.7', 'Tech');
        $this->assertTrue($r['ok'], $r['message']);
        $dev = $this->dev($this->lin);
        $st = json_decode((string) $dev['update_state_json'], true);
        $this->assertSame('0.9.7', $st['forced_version']);
        $this->assertNotContains('0.9.7', $st['failed_versions']);
        $this->assertSame('0.9.7', $this->u()->offeredReleaseUncached($dev)['version']);
        $this->assertSame('0.9.7', $this->u()->manifestFor($dev)['version']);
        $e = $this->u()->explainOffer($dev);
        $this->assertSame([true, 'ok', '0.9.7'], [$e['offered'], $e['reason'], $e['version']]);
        // it downloads
        [$c] = $this->h->call('GET', 'agent_update', null, $this->linTok, ['arch' => 'amd64', 'version' => '0.9.7', 'os' => 'linux']);
        $this->assertSame(200, $c);
        // another device is not affected
        $this->assertNull($this->u()->offeredReleaseUncached($this->dev($this->win)));
        // audit row
        $rows = array_values(array_filter($this->h->audit->records(), static fn (array $a): bool => $a['action'] === 'Agent Update Pushed'));
        $this->assertCount(1, $rows);
        $this->assertStringContainsString("Device {$this->lin}", $rows[0]['description']);
        $this->assertStringContainsString('0.9.7', $rows[0]['description']);
        $this->assertStringContainsString('Tech', $rows[0]['description']);
    }

    public function testTheMarkerSurvivesAnotherVersionsResultAndClearsOnOkOrFailure(): void
    {
        $this->h->publishBinary('0.9.7', 'amd64', 8192, false, 'pilot', 0, '0.0.0', 'linux');
        $this->assertTrue($this->u()->pushUpdate($this->dev($this->lin), '0.9.7')['ok']);
        $this->h->checkin($this->linTok, ['agent_version' => '0.9.6', 'update_result' => ['version' => '0.9.5', 'state' => 'ok']]);
        $this->assertSame('0.9.7', json_decode((string) $this->dev($this->lin)['update_state_json'], true)['forced_version'] ?? null, 'a report about another version leaves it');
        $this->h->checkin($this->linTok, ['agent_version' => '0.9.7', 'update_result' => ['version' => '0.9.7', 'state' => 'ok']]);
        $this->assertArrayNotHasKey('forced_version', json_decode((string) $this->dev($this->lin)['update_state_json'], true));

        // failure: the marker goes and the version is skip-listed as always
        $this->h->q("UPDATE endpoint_agent_devices SET agent_version = '0.9.6', update_state_json = NULL WHERE device_id = {$this->lin}");
        $this->assertTrue($this->u()->pushUpdate($this->dev($this->lin), '0.9.7')['ok']);
        $this->h->checkin($this->linTok, ['agent_version' => '0.9.6', 'update_result' => ['version' => '0.9.7', 'state' => 'failed', 'detail' => 'crash']]);
        $st = json_decode((string) $this->dev($this->lin)['update_state_json'], true);
        $this->assertArrayNotHasKey('forced_version', $st);
        $this->assertContains('0.9.7', $st['failed_versions']);
        $this->assertNull($this->u()->offeredReleaseUncached($this->dev($this->lin)));
    }

    public function testPushRefusals(): void
    {
        $u = $this->u();
        $lin = $this->dev($this->lin);
        $this->assertSame('invalid', $u->pushUpdate($lin, 'banana')['code']);
        $this->assertSame('no_active_release', $u->pushUpdate($lin, '0.9.7')['code']);

        // a build for the wrong OS is refused
        $this->h->publishBinary('0.9.7', 'amd64', 8192, false, 'stable', 100, '0.0.0', 'windows');
        $this->assertSame('no_build_for_os_arch', $u->pushUpdate($lin, '0.9.7')['code']);
        $this->assertArrayNotHasKey('forced_version', json_decode((string) ($this->dev($this->lin)['update_state_json'] ?? '[]'), true) ?: []);

        // wrong arch
        $this->h->publishBinary('0.9.8', 'arm64', 8192, false, 'stable', 100, '0.0.0', 'linux');
        $this->assertSame('no_build_for_os_arch', $u->pushUpdate($lin, '0.9.8')['code']);

        // not newer and below min_version
        $this->h->publishBinary('0.9.6', 'amd64', 8192, false, 'stable', 100, '0.0.0', 'linux');
        $this->assertSame('not_newer', $u->pushUpdate($lin, '0.9.6')['code']);
        $this->h->publishBinary('1.0.0', 'amd64', 8192, false, 'stable', 100, '0.9.7', 'linux');
        $this->assertSame('below_min_version', $u->pushUpdate($lin, '1.0.0')['code']);

        // no stored binary, no https service url
        $this->h->publishBinary('0.9.9', 'amd64', 8192, false, 'stable', 0, '0.0.0', 'linux');
        $this->h->q("UPDATE endpoint_agent_binaries SET active = 0 WHERE version = '0.9.9'");
        $this->assertSame('no_binary_stored', $u->pushUpdate($lin, '0.9.9')['code']);
        $this->h->q("UPDATE endpoint_agent_binaries SET active = 1 WHERE version = '0.9.9'");
        $this->h->module->settings()->set(['service_url' => 'http://insecure.example.test']);
        $this->assertSame('no_https_service_url', $u->pushUpdate($lin, '0.9.9')['code']);

        // a legacy (not hosted) release cannot be pushed
        $this->h->module->settings()->set(['service_url' => 'https://rmm.example.test']);
        $this->assertNull($u->addRelease('2.0.0', 'https://rmm.example.test/x.exe', str_repeat('a', 64), '0.0.0', 'stable', 0, '', 1, 'linux'));
        $this->assertSame('no_binary_stored', $u->pushUpdate($lin, '2.0.0')['code']);

        $this->assertSame([], array_values(array_filter($this->h->audit->records(), static fn (array $a): bool => $a['action'] === 'Agent Update Pushed')));
        $this->assertNull($this->dev($this->lin)['update_state_json'] ?? null);
    }

    public function testTechnicianRouteAuthorisationAndIsolation(): void
    {
        $this->h->publishBinary('0.9.7', 'amd64', 8192, false, 'pilot', 0, '0.0.0', 'linux');
        $admin = $this->h->principal(1, 'Admin');
        $scoped = new \RivetCore\Rmm\Authz\RmmPrincipal(16, 'Scoped');
        $this->h->tenancy->restrictUser(16, [$this->h->clientB]);

        // a limited user cannot reach a device outside their clients: the same 404 as a missing device, and nothing changes
        [$c] = $this->h->tech('POST', [(string) $this->lin, 'agent_update_push'], $scoped, ['version' => '0.9.7']);
        $this->assertSame(404, $c);
        [$c] = $this->h->tech('GET', [(string) $this->lin, 'agent_update'], $scoped);
        $this->assertSame(404, $c);
        $this->assertNull($this->dev($this->lin)['update_state_json'] ?? null);
        $this->assertSame([], array_filter($this->h->audit->records(), static fn (array $a): bool => $a['action'] === 'Agent Update Pushed'));

        // no ability to manage: 403 whatever the body
        $viewer = new \RivetCore\Rmm\Authz\RmmPrincipal(12, 'Viewer');
        [$c] = $this->h->tech('POST', [(string) $this->lin, 'agent_update_push'], $viewer, ['version' => '0.9.7']);
        $this->assertSame(403, $c);
        $this->assertNull($this->dev($this->lin)['update_state_json'] ?? null);

        // unauthenticated is refused
        [$c] = $this->h->tech('POST', [(string) $this->lin, 'agent_update_push'], null, ['version' => '0.9.7']);
        $this->assertContains($c, [401, 403]);

        // validation, then the admin pushes
        [$c, $j] = $this->h->tech('POST', [(string) $this->lin, 'agent_update_push'], $admin, []);
        $this->assertSame([422, 'invalid'], [$c, $j['code']]);
        [$c, $j] = $this->h->tech('POST', [(string) $this->lin, 'agent_update_push'], $admin, ['version' => '9.9.9']);
        $this->assertSame([422, 'no_active_release'], [$c, $j['code']]);
        [$c, $j] = $this->h->tech('POST', [(string) $this->lin, 'agent_update_push'], $admin, ['version' => '0.9.7']);
        $this->assertSame([200, true, '0.9.7'], [$c, $j['ok'], $j['version']]);
        [$c] = $this->h->tech('GET', [(string) $this->lin, 'agent_update_push'], $admin);
        $this->assertSame(405, $c);
        [$c, $j] = $this->h->tech('GET', [(string) $this->lin, 'agent_update'], $admin);
        $this->assertSame([200, true, 'ok', '0.9.7'], [$c, $j['data']['offered'], $j['data']['reason'], $j['data']['version']]);
        $rows = array_filter($this->h->audit->records(), static fn (array $a): bool => $a['action'] === 'Agent Update Pushed');
        $this->assertCount(1, $rows);
        $this->assertStringContainsString('Admin', array_values($rows)[0]['description']);
    }

    // ------------------------------------------------------------------ the effective ring: check-in, download, explanation and push agree

    private function pinRing(int $deviceId, string $ring): void
    {
        $this->assertSame([], $this->h->module->settings()->update(['features_json' => ['monitoring' => true, 'metrics' => true, 'jobs' => true, 'updates' => true, 'policies' => true]]));
        $p = $this->h->module->policyStore()->create(['name' => "Ring $ring $deviceId", 'settings' => ['agent.ring' => $ring]], 1);
        $this->h->module->policyStore()->assign((int) $p['policy_id'], ['scope_type' => 'device', 'scope_id' => $deviceId], 1);
    }

    /** @return array{0:int,1:string} the status of the download and its body ('' when nothing streamed) */
    private function download(string $version): array
    {
        $r = $this->h->call('GET', 'agent_update', null, $this->linTok, ['arch' => 'amd64', 'version' => $version, 'os' => 'linux']);

        return [$r[0], $r[3]->file === null ? '' : (string) file_get_contents($r[3]->file->path)];
    }

    public function testAPolicyPilotRingIsOfferedAndDownloadsAndExplains(): void
    {
        $bin = $this->h->publishBinary('0.9.7', 'amd64', 8192, false, 'pilot', 100, '0.0.0', 'linux');
        $this->pinRing($this->lin, 'pilot');
        $this->assertSame('stable', $this->dev($this->lin)['ring'], 'the stored ring is not the policy ring');
        $c = $this->h->checkin($this->linTok, ['agent_version' => '0.9.6']);
        $this->assertSame('0.9.7', $c[2]['update']['version'] ?? null, 'the check-in offers the pilot release');
        [$code, $bytes] = $this->download('0.9.7');
        $this->assertSame(200, $code, 'and the download streams it');
        $this->assertSame($bin['bytes'], $bytes);
        $e = $this->u()->explainOffer($this->dev($this->lin));
        $this->assertSame([true, 'ok', '0.9.7'], [$e['offered'], $e['reason'], $e['version']]);
        $this->assertSame('0.9.7', $this->u()->hostedBinaryFor($this->dev($this->lin), 'amd64', '0.9.7', 'linux')['version'] ?? null);
        // the technician surfaces report the same
        $admin = $this->h->principal(1, 'Admin');
        [$tc, $j] = $this->h->tech('GET', [(string) $this->lin, 'agent_update'], $admin);
        $this->assertSame([200, true, 'ok'], [$tc, $j['data']['offered'], $j['data']['reason']]);
        // with the policies switch off the check-in ignores the policy, and so do the download and the explanation
        $this->assertSame([], $this->h->module->settings()->update(['features_json' => ['monitoring' => true, 'metrics' => true, 'jobs' => true, 'updates' => true, 'policies' => false]]));
        $this->assertSame('wrong_ring', $this->u()->explainOffer($this->dev($this->lin))['reason']);
        $this->assertSame(404, $this->download('0.9.7')[0]);
        $this->assertNull($this->h->checkin($this->linTok, ['agent_version' => '0.9.6'])[2]['update'] ?? null, 'and so does the check-in');
    }

    public function testAStableDeviceWithNoPolicyIsNotOfferedAPilotReleaseAndCannotDownloadIt(): void
    {
        $this->h->publishBinary('0.9.7', 'amd64', 8192, false, 'pilot', 100, '0.0.0', 'linux');
        $c = $this->h->checkin($this->linTok, ['agent_version' => '0.9.6']);
        $this->assertNull($c[2]['update'] ?? null);
        $this->assertSame(404, $this->download('0.9.7')[0]);
        $e = $this->u()->explainOffer($this->dev($this->lin));
        $this->assertSame([false, 'wrong_ring'], [$e['offered'], $e['reason']]);
    }

    public function testAPolicyStableRingOverridesAPilotDevice(): void
    {
        $this->h->publishBinary('0.9.7', 'amd64', 8192, false, 'pilot', 100, '0.0.0', 'linux');
        $this->h->q("UPDATE endpoint_agent_devices SET ring = 'pilot' WHERE device_id = {$this->lin}");
        $this->assertSame('0.9.7', $this->h->checkin($this->linTok, ['agent_version' => '0.9.6'])[2]['update']['version'] ?? null, 'no policy: the device ring pilot is offered the pilot release');
        $this->assertSame(200, $this->download('0.9.7')[0]);
        $this->pinRing($this->lin, 'stable');
        $offered = $this->h->checkin($this->linTok, ['agent_version' => '0.9.6'])[2]['update'] ?? null;
        $this->assertNull($offered, 'the policy ring stable wins over the device ring, as in the check-in');
        $this->assertSame(404, $this->download('0.9.7')[0], 'the download agrees');
        $this->assertSame('wrong_ring', $this->u()->explainOffer($this->dev($this->lin))['reason']);
    }

    public function testAForcedPushDownloadsWithNoRingInvolved(): void
    {
        $bin = $this->h->publishBinary('0.9.7', 'amd64', 8192, false, 'pilot', 0, '0.0.0', 'linux');
        $this->assertSame('stable', $this->dev($this->lin)['ring']);
        $this->assertSame(404, $this->download('0.9.7')[0]);
        $this->assertTrue($this->u()->pushUpdate($this->dev($this->lin), '0.9.7', 'Tech')['ok']);
        [$code, $bytes] = $this->download('0.9.7');
        $this->assertSame([200, $bin['bytes']], [$code, $bytes]);
        $this->assertSame('0.9.7', $this->h->checkin($this->linTok, ['agent_version' => '0.9.6'])[2]['update']['version'] ?? null);
    }

    public function testAPolicyRingDoesNotLetALimitedUserReachAnotherClientsDevice(): void
    {
        $this->h->publishBinary('0.9.7', 'amd64', 8192, false, 'pilot', 0, '0.0.0', 'linux');
        $this->pinRing($this->lin, 'pilot');
        $scoped = new \RivetCore\Rmm\Authz\RmmPrincipal(16, 'Scoped');
        $this->h->tenancy->restrictUser(16, [$this->h->clientB]);
        [$c] = $this->h->tech('GET', [(string) $this->lin, 'agent_update'], $scoped);
        $this->assertSame(404, $c);
        [$c] = $this->h->tech('POST', [(string) $this->lin, 'agent_update_push'], $scoped, ['version' => '0.9.7']);
        $this->assertSame(404, $c);
        $this->assertNull($this->dev($this->lin)['update_state_json'] ?? null);
    }
}
