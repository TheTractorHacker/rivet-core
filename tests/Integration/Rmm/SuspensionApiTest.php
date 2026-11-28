<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Audit\AuditService;
use RivetCore\Audit\Migration\Migration0001AuditEvents;
use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Suspension\SuspensionActions;
use RivetCore\Support\NullRequestContext;
use RivetCore\Testing\InMemoryRmmEvents;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\AutomationTestCase;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\RmmHarness;
use RivetCore\Tests\Support\ScratchDb;

/**
 * Execution hardening P2: the technician REST routes of the emergency suspension (`endpoint_devices/suspensions`, `endpoint_devices/{id}/suspension`) and how the job
 * routes report a suspension (409 `suspended` with the `suspension_id`).
 */
final class SuspensionApiTest extends AutomationTestCase
{
    private const CLIENT_ADMIN_A = 20;

    private MysqliDatabase $auditDb;
    private ?\mysqli $auditConn = null;
    private int $a1 = 0;
    private int $b1 = 0;
    private RmmPrincipal $adminA;

    protected function makeHarness(): RmmHarness
    {
        $this->bus = new InMemoryRmmEvents();
        $m = ScratchDb::connect();
        $this->assertNotNull($m);
        $this->auditConn = $m;
        $this->auditDb = new MysqliDatabase($m);
        (new Migration0001AuditEvents())->up($this->auditDb);
        $this->auditDb->execute('DELETE FROM audit_events');
        $run = [RmmAbility::DEVICE_VIEW, RmmAbility::JOB_RUN_SAVED];
        $policy = new AllowUsersPolicy([
            1 => true,
            10 => [...$run, RmmAbility::JOB_RUN_SCRIPT],
            11 => [...$run, RmmAbility::JOB_APPROVE],
            13 => [...$run, RmmAbility::JOB_APPROVE],
            12 => [RmmAbility::DEVICE_VIEW],
            16 => [...$run, RmmAbility::JOB_APPROVE, RmmAbility::DEVICE_MANAGE],
            self::CLIENT_ADMIN_A => true,
        ]);

        return new RmmHarness(null, null, ['allow_linux' => true, 'audit_service' => new AuditService($this->auditDb, new NullRequestContext())], false, null, $policy, null, $this->bus);
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->h->tenancy->restrictUser(self::CLIENT_ADMIN_A, [$this->h->clientA]);
        $this->adminA = new RmmPrincipal(self::CLIENT_ADMIN_A, 'Admin A');
        $this->a1 = $this->device('A-1', null, 'linux')[0];
        $this->b1 = $this->device('B-1', $this->h->clientB, 'linux')[0];
    }

    protected function tearDown(): void
    {
        $this->auditConn?->close();
        parent::tearDown();
    }

    public function testTheRoutesSuspendListReadResumeAndReportADevicesState(): void
    {
        $this->assertSame(201, $this->h->tech('POST', [(string) $this->a1, 'jobs'], $this->tech, ['type' => 'shell', 'script' => 'uptime'])[0]);
        [$c, $j] = $this->h->tech('POST', ['suspensions'], $this->admin, ['scope_type' => 'client', 'scope_id' => $this->h->clientA, 'reason' => 'incident 7']);
        $this->assertSame(201, $c, json_encode($j) ?: '');
        $this->assertSame(1, $j['cancelled_jobs']);
        $id = (int) $j['suspension']['suspension_id'];
        $this->assertSame(['client', $this->h->clientA, 'incident 7', true, 1], [$j['suspension']['scope_type'], $j['suspension']['scope_id'], $j['suspension']['reason'], $j['suspension']['active'], $j['suspension']['created_by']]);

        [$c, $j] = $this->h->tech('GET', ['suspensions'], $this->viewer);
        $this->assertSame([200, 1, $id], [$c, $j['total'], $j['data'][0]['suspension_id']], 'reading needs only device.view');
        [$c, $j] = $this->h->tech('GET', ['suspensions', (string) $id], $this->viewer);
        $this->assertSame([200, $id], [$c, $j['suspension']['suspension_id']]);
        [$c, $j] = $this->h->tech('GET', [(string) $this->a1, 'suspension'], $this->viewer);
        $this->assertSame([200, true, [$id]], [$c, $j['suspended'], array_column($j['suspensions'], 'suspension_id')]);
        $this->assertSame(['powershell', 'python', 'shell'], (static function (array $t): array {
            sort($t);

            return $t;
        })($j['job_types']));

        // the job routes say why, with the suspension id
        [$c, $j] = $this->h->tech('POST', [(string) $this->a1, 'jobs'], $this->tech, ['type' => 'shell', 'script' => 'uptime']);
        $this->assertSame([409, 'suspended', $id], [$c, $j['code'], $j['suspension_id'] ?? null]);
        $this->assertSame(201, $this->h->tech('POST', [(string) $this->a1, 'jobs'], $this->tech, ['type' => 'collect'])[0], 'other job types are queued');
        $this->assertSame(201, $this->h->tech('POST', [(string) $this->b1, 'jobs'], $this->tech, ['type' => 'shell', 'script' => 'uptime'])[0], 'client B is not suspended');
        [$c, $j] = $this->h->tech('POST', ['suspensions'], $this->admin, ['scope_type' => 'client', 'scope_id' => $this->h->clientA, 'reason' => 'again']);
        $this->assertSame([409, 'conflict', $id], [$c, $j['code'], $j['suspension_id']]);

        [$c, $j] = $this->h->tech('POST', ['suspensions', (string) $id, 'resume'], $this->admin, ['reason' => 'contained']);
        $this->assertSame([200, false, 'contained'], [$c, $j['suspension']['active'], $j['suspension']['lift_reason']]);
        $this->assertSame(409, $this->h->tech('POST', ['suspensions', (string) $id, 'resume'], $this->admin, ['reason' => 'twice'])[0]);
        [$c, $j] = $this->h->tech('GET', [(string) $this->a1, 'suspension'], $this->viewer);
        $this->assertSame([200, false], [$c, $j['suspended']]);
        $this->assertSame(201, $this->h->tech('POST', [(string) $this->a1, 'jobs'], $this->tech, ['type' => 'shell', 'script' => 'uptime'])[0], 'lifting restores');
        [, $j] = $this->h->tech('GET', ['suspensions'], $this->admin);
        $this->assertSame(0, $j['total'], 'lifted ones are history');
        [, $j] = $this->h->tech('GET', ['suspensions'], $this->admin, null, ['include_lifted' => '1']);
        $this->assertSame(1, $j['total']);
    }

    public function testAnInstanceSuspensionRefusesTargetRunsAndTheRunsRouteSaysSo(): void
    {
        $lib = $this->h->module->scriptActions()->createScript($this->admin, ['name' => 'Fix', 'language' => 'bash', 'body' => "echo fix\n"])->data['script'];
        [$c, $j] = $this->h->tech('POST', ['suspensions'], $this->admin, ['scope_type' => 'instance', 'reason' => 'stop everything']);
        $this->assertSame(201, $c);
        [$c, $r] = $this->h->tech('POST', ['runs'], $this->tech, ['library_script_id' => $lib['script_id'], 'target' => ['type' => 'all', 'id' => 0]]);
        $this->assertSame([409, 'suspended', (int) $j['suspension']['suspension_id']], [$c, $r['code'], $r['suspension_id'] ?? null]);
        [$c, $r] = $this->h->tech('POST', [(string) $this->b1, 'jobs'], $this->tech, ['library_script_id' => $lib['script_id']]);
        $this->assertSame([409, 'suspended'], [$c, $r['code']]);
    }

    public function testAWriteIsRefusedBeforeItsBodyIsReadAndTheRefusalIsAudited(): void
    {
        $id = (int) $this->h->module->suspensionActions()->suspend($this->admin, ['scope_type' => 'device', 'scope_id' => $this->a1, 'reason' => 'x'])->data['suspension']['suspension_id'];
        foreach (['{not json', '[1,2]', json_encode(['scope_type' => 'warp']), json_encode(['scope_type' => 'device', 'scope_id' => $this->a1, 'reason' => 'x'])] as $body) {
            [$c, $j] = $this->h->tech('POST', ['suspensions'], $this->viewer, (string) $body);
            $this->assertSame([403, 'forbidden'], [$c, $j['code']], (string) $body);
            [$c] = $this->h->tech('POST', ['suspensions', (string) $id, 'resume'], $this->tech, (string) $body);
            $this->assertSame(403, $c);
        }
        $denied = $this->auditDb->fetchAll("SELECT actor_user_id, metadata_json FROM audit_events WHERE event_type = ? ORDER BY audit_id", [SuspensionActions::EVENT_DENIED]);
        $this->assertCount(8, $denied, 'every refused write is an audit event');
        $this->assertSame([12, 'suspend'], [(int) $denied[0]['actor_user_id'], json_decode((string) $denied[0]['metadata_json'], true)['operation']]);
        $this->assertSame([10, 'resume'], [(int) $denied[1]['actor_user_id'], json_decode((string) $denied[1]['metadata_json'], true)['operation']]);
        $this->assertTrue($this->h->module->suspensions()->find($id)['active']);
        // an authorized caller with a bad body gets the body errors
        $this->assertSame(400, $this->h->tech('POST', ['suspensions'], $this->admin, '[1,2]')[0]);
        $this->assertSame(422, $this->h->tech('POST', ['suspensions'], $this->admin, ['scope_type' => 'warp', 'reason' => 'x'])[0]);
        $this->assertSame(422, $this->h->tech('POST', ['suspensions', (string) $id, 'resume'], $this->admin, ['reason' => ''])[0]);
    }

    public function testAClientAdministratorSeesAndTouchesOnlyHisOwnClientOverHttp(): void
    {
        $b = (int) $this->h->module->suspensionActions()->suspend($this->admin, ['scope_type' => 'client', 'scope_id' => $this->h->clientB, 'reason' => 'B'])->data['suspension']['suspension_id'];
        $this->assertSame(404, $this->h->tech('POST', ['suspensions'], $this->adminA, ['scope_type' => 'device', 'scope_id' => $this->b1, 'reason' => 'x'])[0]);
        $this->assertSame(404, $this->h->tech('GET', ['suspensions', (string) $b], $this->adminA)[0]);
        $this->assertSame(404, $this->h->tech('POST', ['suspensions', (string) $b, 'resume'], $this->adminA, ['reason' => 'x'])[0]);
        $this->assertSame(404, $this->h->tech('GET', [(string) $this->b1, 'suspension'], $this->adminA)[0]);
        $this->assertSame(403, $this->h->tech('POST', ['suspensions'], $this->adminA, ['scope_type' => 'instance', 'reason' => 'x'])[0]);
        [$c, $j] = $this->h->tech('POST', ['suspensions'], $this->adminA, ['scope_type' => 'device', 'scope_id' => $this->a1, 'reason' => 'mine']);
        $this->assertSame(201, $c);
        [, $j] = $this->h->tech('GET', ['suspensions'], $this->adminA);
        $this->assertSame([1, 'device'], [$j['total'], $j['data'][0]['scope_type']]);
        $this->assertTrue($this->h->module->suspensions()->find($b)['active']);
    }

    public function testUnknownPathsAndMethods(): void
    {
        $this->assertSame(405, $this->h->tech('PUT', ['suspensions'], $this->admin, [])[0]);
        $this->assertSame(405, $this->h->tech('DELETE', ['suspensions', '1'], $this->admin)[0]);
        $this->assertSame(405, $this->h->tech('GET', ['suspensions', '1', 'resume'], $this->admin)[0]);
        $this->assertSame(404, $this->h->tech('GET', ['suspensions', 'abc'], $this->admin)[0]);
        $this->assertSame(404, $this->h->tech('GET', ['suspensions', '1', 'nope'], $this->admin)[0]);
        $this->assertSame(404, $this->h->tech('GET', ['suspensions', '999'], $this->admin)[0]);
        $this->assertSame(405, $this->h->tech('POST', [(string) $this->a1, 'suspension'], $this->admin, [])[0]);
        $this->assertSame(404, $this->h->tech('GET', [(string) $this->a1, 'suspension', 'x'], $this->admin)[0]);
        $this->assertSame(404, $this->h->tech('GET', ['999999', 'suspension'], $this->admin)[0]);
        $this->assertSame(401, $this->h->tech('GET', ['suspensions'], null)[0]);
    }
}
