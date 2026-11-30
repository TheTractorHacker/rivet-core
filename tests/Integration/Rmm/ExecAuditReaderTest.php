<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Exec\ExecAudit;
use RivetCore\Testing\InMemoryRmmEvents;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\AutomationTestCase;
use RivetCore\Tests\Support\RmmHarness;

/**
 * Lane B3: reading the execution audit trail (`ExecAuditReader`, `GET endpoint_devices/exec_audit`): `rmm.audit.read` or `rmm.admin`; a caller limited to some
 * clients reads only theirs (never a row of another client, of no client or of several); filters by device, client, requester, approver, context, actual context,
 * result, event, job and date; paged, newest first.
 */
final class ExecAuditReaderTest extends AutomationTestCase
{
    private const AUDITOR = 30;
    private const AUDITOR_A = 31;
    private const AUDITOR_B = 32;
    private const ADMIN_A = 33;

    private int $a1 = 0;
    private int $b1 = 0;
    private string $a1T = '';
    private string $b1T = '';
    /** @var array<string,string> name => job id */
    private array $jobs = [];
    private int $approvalId = 0;

    protected function makeHarness(): RmmHarness
    {
        $this->bus = new InMemoryRmmEvents();
        $run = [RmmAbility::DEVICE_VIEW, RmmAbility::JOB_RUN_SAVED];
        $read = [RmmAbility::DEVICE_VIEW, RmmAbility::AUDIT_READ];

        return new RmmHarness(null, null, ['allow_linux' => true], false, null, new AllowUsersPolicy([
            1 => true,
            10 => [...$run, RmmAbility::JOB_RUN_SCRIPT],
            11 => [...$run, RmmAbility::JOB_APPROVE],
            12 => [RmmAbility::DEVICE_VIEW],
            13 => [...$run, RmmAbility::JOB_APPROVE],
            16 => [...$run, RmmAbility::JOB_RUN_SCRIPT, RmmAbility::JOB_APPROVE],
            self::AUDITOR => $read, self::AUDITOR_A => $read, self::AUDITOR_B => $read,
            self::ADMIN_A => true,
        ]), null, $this->bus);
    }

    protected function setUp(): void
    {
        parent::setUp();
        foreach ([self::AUDITOR_A => $this->h->clientA, self::AUDITOR_B => $this->h->clientB, self::ADMIN_A => $this->h->clientA] as $u => $c) {
            $this->h->tenancy->restrictUser($u, [$c]);
        }
        [$this->a1, $this->a1T] = $this->device('A1', null, 'linux');
        [$this->b1, $this->b1T] = $this->device('B1', $this->h->clientB, 'linux');
        $this->checkin($this->a1T, ['job:shell', 'exec:restricted']);
        $this->h->q('DELETE FROM audit_events');
        $this->seed();
    }

    private function who(int $id): RmmPrincipal
    {
        return new RmmPrincipal($id, 'User ' . $id);
    }

    private function report(string $token, string $job, array $body): void
    {
        [$c] = $this->h->call('POST', 'agent_jobs', ['job_id' => $job, 'attempt' => 1] + $body, $token);
        $this->assertSame(200, $c);
    }

    /** A scenario across both clients and the instance. */
    private function seed(): void
    {
        $t = $this->h->module->technician();
        $r = $t->submitJob($this->tech, $this->a1, ['type' => 'shell', 'script' => 'uptime']);
        $this->jobs['a1ok'] = (string) $r->data['job_id'];
        $this->report($this->a1T, $this->jobs['a1ok'], ['state' => 'succeeded', 'exit_code' => 0]);
        $r = $t->submitJob($this->scoped, $this->b1, ['type' => 'shell', 'script' => 'df -h']);
        $this->assertSame(201, $r->http, $r->message);
        $this->jobs['b1fail'] = (string) $r->data['job_id'];
        $this->report($this->b1T, $this->jobs['b1fail'], ['state' => 'failed', 'exit_code' => 2]);
        $row = $this->h->module->devices()->find($this->a1);
        $this->assertNotNull($row);
        $c = $this->h->module->jobs()->create($row, 'shell', 'id', [], null, false, 10, ['execution_context' => 'restricted']);
        $this->jobs['a1mismatch'] = (string) $c['job_id'];
        $this->report($this->a1T, $this->jobs['a1mismatch'], ['state' => 'succeeded', 'exit_code' => 0, 'actual_context' => 'system']);
        // an approved library run on A
        $s = $this->h->module->scriptActions()->createScript($this->tech, ['name' => 'Flagged', 'language' => 'bash', 'body' => "echo x\n", 'requires_approval' => true]);
        $a = $this->h->module->scriptActions()->runOnDevice($this->tech, $this->a1, ['library_script_id' => $s->data['script']['script_id']]);
        $this->approvalId = (int) $a->data['approval_id'];
        $this->assertTrue($this->h->module->scriptActions()->decide($this->approver, $this->approvalId, true)->ok);
        // a denial on B, an instance-wide suspension and its resume (no client)
        $this->assertSame(403, $t->submitJob($this->viewer, $this->b1, ['type' => 'shell', 'script' => 'whoami'])->http);
        $sus = $this->h->module->suspensionActions()->suspend($this->admin, ['scope_type' => 'instance', 'reason' => 'drill']);
        $this->assertSame(201, $sus->http);
        $this->assertTrue($this->h->module->suspensionActions()->resume($this->admin, (int) $sus->data['suspension']['suspension_id'], ['reason' => 'done'])->ok);
    }

    /**
     * @param array<string,string> $query
     * @return array{0:int,1:array<string,mixed>}
     */
    private function api(int $who, array $query = []): array
    {
        [$c, $j] = $this->h->tech('GET', ['exec_audit'], $this->who($who), null, $query);

        return [$c, is_array($j) ? $j : []];
    }

    /** @param array<string,mixed> $page @return list<string> event names */
    private static function events(array $page): array
    {
        return array_map(static fn (array $r): string => (string) $r['event'], $page['data']);
    }

    /** @param list<array<string,mixed>> $rows @return list<string> the distinct event names, sorted */
    private static function kinds(array $rows): array
    {
        $e = array_values(array_unique(array_map(static fn (array $r): string => (string) $r['event'], $rows)));
        sort($e);

        return $e;
    }

    public function testAnUnrestrictedReaderSeesTheWholeTrailNewestFirst(): void
    {
        $all = (int) $this->h->one("SELECT COUNT(*) FROM audit_events WHERE event_type LIKE 'rmm.exec.%'");
        $this->assertGreaterThan(10, $all);
        [$c, $p] = $this->api(self::AUDITOR, ['per_page' => '200']);
        $this->assertSame([200, $all, $all], [$c, $p['total'], count($p['data'])]);
        $ids = array_column($p['data'], 'audit_id');
        $sorted = $ids;
        rsort($sorted);
        $this->assertSame($sorted, $ids, 'newest first');
        $this->assertContains('suspended', self::events($p), 'instance-wide rows are visible to an unrestricted reader');
        $this->assertSame(['audit_id', 'event', 'created_at', 'actor_user_id', 'entity_type', 'entity_id', 'summary', 'data'], array_keys($p['data'][0]));
        [$c, $admin] = $this->api(1, ['per_page' => '200']);
        $this->assertSame([200, $all], [$c, $admin['total']], 'rmm.admin reads it too');
    }

    public function testAReaderLimitedToSomeClientsSeesOnlyTheirRows(): void
    {
        foreach ([self::AUDITOR_A => $this->h->clientA, self::AUDITOR_B => $this->h->clientB, self::ADMIN_A => $this->h->clientA] as $u => $client) {
            [$c, $p] = $this->api($u, ['per_page' => '200']);
            $this->assertSame(200, $c);
            $this->assertGreaterThan(0, $p['total'], "user $u");
            foreach ($p['data'] as $r) {
                $this->assertSame($client, $r['data']['client_id'], "user $u sees only client $client: " . json_encode($r));
            }
            $this->assertNotContains('suspended', self::events($p), 'an instance-wide row is not shown to a limited reader');
            $expected = (int) $this->h->one("SELECT COUNT(*) FROM audit_events WHERE event_type LIKE 'rmm.exec.%' AND JSON_VALUE(metadata_json, '$.client_id') = '$client'");
            $this->assertSame($expected, $p['total']);
        }
        // a filter naming the other client, its device or its job: an empty page, exactly as an id that does not exist
        foreach ([['client_id' => (string) $this->h->clientB], ['device_id' => (string) $this->b1], ['job_id' => $this->jobs['b1fail']], ['client_id' => '999999'], ['device_id' => '999999']] as $q) {
            [$c, $p] = $this->api(self::AUDITOR_A, $q);
            $this->assertSame([200, 0, []], [$c, $p['total'], $p['data']], json_encode($q) ?: '');
        }
        $this->assertSame(0, (int) $this->h->one("SELECT COUNT(*) FROM audit_events WHERE actor_user_id = " . self::AUDITOR_A), 'nothing written');
    }

    public function testFilters(): void
    {
        $count = fn (array $q): int => $this->api(self::AUDITOR, $q + ['per_page' => '200'])[1]['total'];
        $rows = fn (array $q): array => $this->api(self::AUDITOR, $q + ['per_page' => '200'])[1]['data'];
        foreach ($rows(['device_id' => (string) $this->b1]) as $r) {
            $this->assertContains($this->b1, $r['data']['device_ids']);
        }
        $this->assertSame(['denied', 'job_finished', 'run_queued'], self::kinds($rows(['device_id' => (string) $this->b1])), 'the run, its outcome and the denial on B1');
        foreach ($rows(['requested_by' => '16']) as $r) {
            $this->assertSame(16, $r['data']['requested_by']);
        }
        $this->assertSame(2, $count(['requested_by' => '16']), 'the queued run and the outcome of user 16');
        $approved = $rows(['approver_id' => '11']);
        $this->assertSame(['approval_granted', 'run_queued'], self::kinds($approved), 'who approved: the decision and the approved run (its job has not finished yet)');
        $this->assertSame([$this->jobs['a1mismatch']], array_column(array_column($rows(['actual_context' => 'system']), 'data'), 'job_id'), 'only the job that reported it');
        $this->assertSame([$this->jobs['a1mismatch']], array_column(array_column($rows(['context' => 'restricted']), 'data'), 'job_id'));
        $this->assertSame(['context_failure'], self::events(['data' => $rows(['context' => 'restricted'])]));
        $this->assertSame([$this->jobs['a1mismatch'], $this->jobs['b1fail']], array_column(array_column($rows(['result' => 'failed']), 'data'), 'job_id'), 'a mismatch is a failure');
        $this->assertSame(3, $count(['event' => 'job_finished,context_failure']));
        $this->assertSame(1, $count(['event' => 'context_failure']));
        $this->assertSame(2, $count(['job_id' => $this->jobs['a1ok']]), 'its run and its outcome');
        $this->assertSame(1, $count(['client_id' => (string) $this->h->clientB, 'event' => 'denied']));
        $today = (string) $this->h->one('SELECT CURDATE()');   // created_at is in the database's time zone
        $this->assertSame($count([]), $count(['from' => $today, 'to' => $today]));
        $this->assertSame(0, $count(['to' => '2001-01-01']));
        $this->assertSame(0, $count(['from' => '2999-01-01 00:00:00']));
    }

    public function testPagingIsStable(): void
    {
        [, $all] = $this->api(self::AUDITOR, ['per_page' => '200']);
        [, $p1] = $this->api(self::AUDITOR, ['per_page' => '3', 'page' => '1']);
        [, $p2] = $this->api(self::AUDITOR, ['per_page' => '3', 'page' => '2']);
        $this->assertSame([3, (int) ceil($all['total'] / 3), 1, 3], [$p1['per_page'], $p1['pages'], $p1['page'], count($p1['data'])]);
        $this->assertSame(array_slice(array_column($all['data'], 'audit_id'), 0, 6), [...array_column($p1['data'], 'audit_id'), ...array_column($p2['data'], 'audit_id')]);
        [, $last] = $this->api(self::AUDITOR, ['per_page' => '3', 'page' => '999']);
        $this->assertSame($p1['pages'], $last['page'], 'a page past the end is the last one');
        [, $max] = $this->api(self::AUDITOR, ['per_page' => '5000']);
        $this->assertSame(200, $max['per_page']);
    }

    public function testRefusalsAndBadInput(): void
    {
        [$c, $j] = $this->api(12);
        $this->assertSame([403, 'forbidden'], [$c, $j['code']]);
        $denied = $this->h->rows("SELECT metadata_json FROM audit_events WHERE event_type = 'rmm.exec.denied' AND actor_user_id = 12 AND entity_type = 'rmm_exec_audit'");
        $this->assertCount(1, $denied, 'the refusal is audited');
        $this->assertSame('audit_read_permission', json_decode((string) $denied[0]['metadata_json'], true)['reason']);
        foreach ([['device_id' => 'abc'], ['client_id' => '-1'], ['requested_by' => '1.5'], ['context' => 'root'], ['actual_context' => 'SYSTEM'], ['result' => 'queued'], ['event' => 'job_finished,nope'],
            ['event' => ','], ['job_id' => 'x'], ['from' => '2026-13-40'], ['to' => 'yesterday']] as $q) {
            [$c, $j] = $this->api(self::AUDITOR, $q);
            $this->assertSame([422, 'invalid'], [$c, $j['code'] ?? null], json_encode($q) ?: '');
        }
        [$c] = $this->h->tech('POST', ['exec_audit'], $this->who(self::AUDITOR), []);
        $this->assertSame(405, $c);
        [$c] = $this->h->tech('GET', ['exec_audit', '5'], $this->who(self::AUDITOR));
        $this->assertSame(404, $c);
        [$c] = $this->h->tech('GET', ['exec_audit'], null);
        $this->assertSame(401, $c);
    }

    public function testTheServiceAnswersLikeTheRoute(): void
    {
        $r = $this->h->module->execAuditReader()->page($this->who(self::AUDITOR_B), ['event' => ExecAudit::EVENT_JOB_FINISHED]);
        $this->assertTrue($r->ok);
        $this->assertSame([$this->jobs['b1fail']], array_column(array_column($r->data['rows'], 'data'), 'job_id'));
    }
}
