<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Rmm;

use PHPUnit\Framework\TestCase;
use RivetCore\Audit\AuditService;
use RivetCore\Rmm\Exec\ExecAudit;
use RivetCore\Support\NullRequestContext;
use RivetCore\Testing\InMemoryRmmAudit;
use RivetCore\Tests\Support\FakeDatabase;

/**
 * The execution audit trail's shared metadata keys (lane B3): one tenant key, the canonical id lists every filter of ExecAuditReader uses, and content keys
 * that never reach a row whoever passes them.
 */
final class ExecAuditUnitTest extends TestCase
{
    public function testTheTenantKeyIsTheOneClientOrZero(): void
    {
        $one = ExecAudit::normalise('denied', [], 7);
        $this->assertSame([[7], 7, 1], [$one['client_ids'], $one['client_id'], $one['v']]);
        $same = ExecAudit::normalise('denied', ['client_ids' => [7], 'client_id' => 7], 7);
        $this->assertSame([[7], 7], [$same['client_ids'], $same['client_id']]);
        $multi = ExecAudit::normalise('approval_granted', ['client_ids' => [9, 7, 7]], 0);
        $this->assertSame([[7, 9], 0], [$multi['client_ids'], $multi['client_id']], 'several clients: no single tenant');
        $none = ExecAudit::normalise('suspended', ['client_id' => 0], 0);
        $this->assertSame([[], 0], [$none['client_ids'], $none['client_id']]);
        $this->assertSame([3], ExecAudit::normalise('denied', ['client_ids' => ['3', 'x', -1, 0, null]], 0)['client_ids'], 'only positive ids survive');
    }

    public function testDeviceAndApproverListsAreCanonical(): void
    {
        $m = ExecAudit::normalise('approval_requested', ['target' => ['type' => 'device', 'id' => 5], 'device_ids' => [8, 5]], 1);
        $this->assertSame([5, 8], $m['device_ids']);
        $this->assertArrayNotHasKey('approver_ids', $m, 'nobody approved yet');
        $this->assertArrayNotHasKey('device_ids', ExecAudit::normalise('approval_requested', ['target' => ['type' => 'group', 'id' => 5]], 1), 'a group is not a device');
        $this->assertSame([11], ExecAudit::normalise('approval_step', ['approver' => 11], 1)['approver_ids']);
        $this->assertArrayNotHasKey('approver_ids', ExecAudit::normalise('denied', ['approver' => 11], 1), 'a refused approver approved nothing');
        $this->assertSame([1, 11], ExecAudit::normalise('approval_granted', ['approvers' => [11, 1]], 1)['approver_ids']);
        $this->assertSame([4], ExecAudit::normalise('self_approved', ['approved_by' => 4], 1)['approver_ids']);
        $this->assertSame([2, 3], ExecAudit::normalise('job_finished', ['approved_by' => [3, 2]], 1)['approver_ids']);
        $big = ExecAudit::normalise('run_queued', ['device_ids' => range(1, ExecAudit::MAX_IDS + 50)], 1);
        $this->assertCount(ExecAudit::MAX_IDS, $big['device_ids']);
        $this->assertTrue($big['device_ids_truncated']);
    }

    public function testContentKeysAreDroppedAtAnyDepth(): void
    {
        $m = ExecAudit::normalise('run_queued', ['script' => 'echo hunter2', 'params' => ['pw' => 'hunter2'], 'output' => 'hunter2', 'nested' => ['deeper' => ['Script' => 'hunter2', 'keep' => 1]],
            'script_sha256' => str_repeat('a', 64), 'request' => ['script' => 'x'], 'env' => ['A' => 'hunter2']], 1);
        $json = (string) json_encode($m);
        $this->assertStringNotContainsString('hunter2', $json);
        $this->assertSame(1, $m['nested']['deeper']['keep']);
        $this->assertSame(str_repeat('a', 64), $m['script_sha256'], 'the FULL hash is kept');
    }

    public function testAStructuredFailureNeverFailsTheActionUnlessStrict(): void
    {
        $db = new FakeDatabase();
        $db->failWith = new \RuntimeException('audit store down');
        $free = new InMemoryRmmAudit();
        $audit = new ExecAudit($free, new AuditService($db, new NullRequestContext()));
        $logged = ini_set('error_log', '/dev/null');
        try {
            $audit->event('denied', 'Job Denied', 'User 3 denied', 3, 1, 0, 'rmm_job', null, ['reason' => 'run_permission']);
        } finally {
            ini_set('error_log', $logged === false ? '' : $logged);
        }
        $this->assertCount(1, $free->records(), 'the free-text line is written, the structured failure is only logged');
        $this->expectException(\RuntimeException::class);
        $audit->log('resumed', 3, 1, 'rmm_exec_suspension', 1, 'resumed', [], true);
    }
}
