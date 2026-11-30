<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Retention\RetentionService;
use RivetCore\Tests\Support\AutomationTestCase;

/**
 * Lane B3: the execution audit trail is never pruned before the job and approval rows it replaces. Housekeeping prunes finished jobs after
 * `job_retention_days` and approvals after `max(30, job_retention_days)`; `RmmModule::execAuditRetentionDays()` is that horizon and
 * `RetentionService::withAuditFloor()` keeps every audit row at least that long, whatever shorter audit retention the edition stored.
 */
final class ExecAuditRetentionTest extends AutomationTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        $this->h->q('DELETE FROM audit_events');
    }

    public function testTheFloorIsTheJobAndApprovalHorizon(): void
    {
        $this->assertSame(180, $this->h->module->execAuditRetentionDays(), 'the default job_retention_days');
        $this->h->module->settings()->update(['job_retention_days' => 10]);
        $this->assertSame(30, $this->h->module->execAuditRetentionDays(), 'approvals are kept at least 30 days');
        $this->h->module->settings()->update(['job_retention_days' => 400]);
        $this->assertSame(400, $this->h->module->execAuditRetentionDays());
    }

    public function testAnOutcomeWhoseApprovalRowWasPrunedTakesTheApproversFromTheTrail(): void
    {
        // e.g. a schedule approved months ago: its approval row is pruned max(30, job_retention_days) after it was asked for, the schedule still runs
        [$dev, $token] = $this->device('LIN-1', null, 'linux');
        $s = $this->h->module->scriptActions()->createScript($this->tech, ['name' => 'Flagged', 'language' => 'bash', 'body' => "echo x\n", 'requires_approval' => true]);
        $a = $this->h->module->scriptActions()->runOnDevice($this->tech, $dev, ['library_script_id' => $s->data['script']['script_id']]);
        $id = (int) $a->data['approval_id'];
        $this->assertTrue($this->h->module->scriptActions()->decide($this->approver, $id, true)->ok);
        $this->h->q("DELETE FROM rmm_approvals WHERE approval_id = $id");
        $job = (string) $this->h->one("SELECT job_id FROM endpoint_agent_jobs WHERE device_id = $dev");
        [$c] = $this->h->call('POST', 'agent_jobs', ['job_id' => $job, 'attempt' => 1, 'state' => 'succeeded', 'exit_code' => 0], $token);
        $this->assertSame(200, $c);
        $m = json_decode((string) $this->h->one("SELECT metadata_json FROM audit_events WHERE event_type = 'rmm.exec.job_finished' AND entity_id = '$job'"), true);
        $this->assertSame([$id, [11], true, 'run'], [$m['approval_id'], $m['approved_by'], $m['approval_from_trail'], $m['approval_kind']]);
    }

    public function testAnAuditHorizonShorterThanTheJobRetentionNoLongerPrunesTheTrailFirst(): void
    {
        $db = $this->h->db;
        // an outcome 120 days old (its job row is still kept: 180 days) and one 200 days old (its job row is gone)
        foreach ([120, 200] as $age) {
            $db->execute("INSERT INTO audit_events (event_type, action, entity_type, entity_id, metadata_json, created_at) VALUES ('rmm.exec.job_finished', 'job_finished', 'rmm_job', ?, '{\"v\":1}', NOW() - INTERVAL $age DAY)", ["job-$age"]);
        }
        $floor = $this->h->module->execAuditRetentionDays();
        $without = new RetentionService($db);
        $with = (new RetentionService($db))->withAuditFloor($floor);
        // the edition keeps its audit trail 90 days (the baseline minimum) and passes 0 = keep everything for the tables the harness does not have
        $this->assertSame(['audit_events' => 2], $without->plan(0, 90), 'before: the 120 day row would go while its job is still kept');
        $this->assertSame(['audit_events' => 1], $with->plan(0, 90));
        $this->assertSame(['audit_events' => 1], $with->prune(0, 90));
        $this->assertSame(['job-120'], array_column($this->h->rows("SELECT entity_id FROM audit_events WHERE event_type = 'rmm.exec.job_finished'"), 'entity_id'));
    }
}
