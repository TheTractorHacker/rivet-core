<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Audit\AuditService;
use RivetCore\Audit\Migration\Migration0001AuditEvents;
use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Support\NullRequestContext;
use RivetCore\Testing\InMemoryRmmEvents;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\AutomationTestCase;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\RmmHarness;
use RivetCore\Tests\Support\ScratchDb;

/**
 * docs/rmm/JOB_STATES.md as a test: every row of its tables is one case (job row before, event, answer, job row after, outcome rows). A rule changes here and in the
 * document first. The rules it must keep true: no path reaches `running` while the device is suspended; destructive jobs are not started late; expiry is a decision;
 * late results are kept; a final result is recorded once.
 */
final class JobStateTableTest extends AutomationTestCase
{
    private MysqliDatabase $auditDb;
    private ?\mysqli $auditConn = null;
    private int $dev = 0;
    private string $tok = '';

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
        ]);

        return new RmmHarness(null, null, ['allow_linux' => true, 'audit_service' => new AuditService($this->auditDb, new NullRequestContext())], false, null, $policy, null, $this->bus);
    }

    protected function setUp(): void
    {
        parent::setUp();
        [$this->dev, $this->tok] = $this->device('TBL', null, 'linux');
    }

    protected function tearDown(): void
    {
        $this->auditConn?->close();
        parent::tearDown();
    }

    private function queue(): string
    {
        $r = $this->h->module->technician()->submitJob($this->tech, $this->dev, ['type' => 'shell', 'script' => 'uptime']);
        $this->assertSame(201, $r->http, $r->message);

        return (string) $r->data['job_id'];
    }

    /** @return array{0:?string,1:?string} */
    private function job(string $id): array
    {
        $r = $this->h->rows("SELECT state, reason FROM endpoint_agent_jobs WHERE job_id = '$id'")[0] ?? [];

        return [$r['state'] ?? null, $r['reason'] ?? null];
    }

    /** @param array<string,mixed> $row */
    private function setRow(string $id, array $row): void
    {
        $set = [];
        $ts = static fn (int $s): string => "'" . gmdate('Y-m-d H:i:s', time() + $s) . "'";
        $set[] = 'state = ' . "'" . addslashes((string) ($row['state'] ?? 'queued')) . "'";
        $set[] = 'reason = ' . (isset($row['reason']) ? "'" . addslashes((string) $row['reason']) . "'" : 'NULL');
        $set[] = 'offered_count = ' . (int) ($row['offered'] ?? 0);
        $set[] = 'destructive = ' . (int) ($row['destructive'] ?? 0);
        $set[] = 'last_offered_at = ' . (isset($row['offered']) && $row['offered'] > 0 ? $ts(-86400) : 'last_offered_at');
        $set[] = 'started_at = ' . (!empty($row['started']) ? $ts(-30) : 'NULL');
        $set[] = 'finished_at = ' . (isset($row['finished_ago']) ? $ts(-(int) $row['finished_ago']) : 'NULL');
        $set[] = 'expires_at = ' . $ts((int) ($row['expires_in'] ?? 3600));
        $this->h->q('UPDATE endpoint_agent_jobs SET ' . implode(', ', $set) . " WHERE job_id = '$id'");
    }

    private function outcomeRows(string $id): int
    {
        return count($this->auditDb->fetchAll("SELECT audit_id FROM audit_events WHERE entity_type = 'rmm_job' AND entity_id = ? AND event_type LIKE 'rmm.exec.job_%'", [$id]));
    }

    /** @return array<string,array{0:array<string,mixed>,1:string,2:string,3:array<string,mixed>}> name => [job before, device condition, event, expected] */
    public static function cells(): array
    {
        $q = ['state' => 'queued', 'offered' => 1];
        $fenced = ['state' => 'queued', 'reason' => 'suspended_after_delivery', 'offered' => 1];
        $guess = ['state' => 'failed', 'reason' => 'never_started', 'offered' => 3, 'finished_ago' => 30];
        $lost = ['state' => 'failed', 'reason' => 'result_lost', 'offered' => 1, 'destructive' => 1, 'finished_ago' => 30];
        $cx = ['state' => 'cancelled', 'reason' => 'execution_suspended', 'offered' => 1, 'finished_ago' => 30];

        return [
            'R1 queued offered' => [$q, '', 'run', [200, 'running', null]],
            'R2 queued offered, suspended' => [$q, 'S', 'run', [409, 'cancelled', 'execution_suspended']],
            'R3 fenced' => [$fenced, '', 'run', [409, 'cancelled', 'execution_suspended']],
            'R4 queued expired' => [$q + ['expires_in' => -10], '', 'run', [409, 'expired', 'expired_before_run']],
            'R5 fenced expired' => [$fenced + ['expires_in' => -10], '', 'run', [409, 'expired', 'expired_while_fenced']],
            'R6 never_started reopens' => [$guess, '', 'run', [200, 'running', 'late_start']],
            'R7 never_started, suspended' => [$guess, 'S', 'run', [409, 'cancelled', 'execution_suspended']],
            'R8 never_started, expired' => [$guess + ['expires_in' => -10], '', 'run', [409, 'failed', 'never_started']],
            'R9 result_lost soon' => [$lost, '', 'run', [200, 'running', 'late_start']],
            'R10 result_lost 2h ago' => [['finished_ago' => 7200] + $lost, '', 'run', [409, 'failed', 'result_lost']],
            'R11 expired' => [['state' => 'expired', 'reason' => 'expired_before_run', 'offered' => 1, 'finished_ago' => 30], '', 'run', [409, 'expired', 'expired_before_run']],
            'R12 cancelled by user' => [['state' => 'cancelled', 'reason' => 'cancelled_by_user', 'offered' => 1, 'finished_ago' => 30], '', 'run', [409, 'cancelled', 'cancelled_by_user']],
            'R13 cancelled by suspension' => [$cx, '', 'run', [409, 'cancelled', 'execution_suspended']],
            'R14 succeeded' => [['state' => 'succeeded', 'offered' => 1, 'started' => true, 'finished_ago' => 30], '', 'run', [409, 'succeeded', null]],
            'R15 timed_out, repeated running' => [['state' => 'timed_out', 'reason' => 'no_result_by_deadline', 'offered' => 1, 'started' => true, 'finished_ago' => 30], '', 'run', [409, 'timed_out', 'no_result_by_deadline']],
            'R16 queued offered, unreadable' => [$q, 'U', 'run', [503, 'queued', null]],
            'R17 repeated running, suspended' => [['state' => 'running', 'offered' => 1, 'started' => true], 'S', 'run', [409, 'cancelled', 'execution_suspended']],
            'R18 repeated running' => [['state' => 'running', 'offered' => 1, 'started' => true], '', 'run', [200, 'running', null]],
            'R19 result_lost that did start' => [['started' => true] + $lost, '', 'run', [409, 'failed', 'result_lost']],
            'R1b the server stamps the start' => [$q, '', 'runold', [200, 'running', null]],
            'R4S queued expired, suspended' => [$q + ['expires_in' => -10], 'S', 'run', [409, 'expired', 'expired_before_run']],
            'R5S fenced expired, suspended' => [$fenced + ['expires_in' => -10], 'S', 'run', [409, 'expired', 'expired_while_fenced']],
            'R8S never_started expired, suspended' => [$guess + ['expires_in' => -10], 'S', 'run', [409, 'failed', 'never_started']],
            'F1 running' => [['state' => 'running', 'offered' => 1, 'started' => true], '', 'final', [200, 'succeeded', null, 1]],
            'F2 running late_start' => [['state' => 'running', 'reason' => 'late_start', 'offered' => 1, 'started' => true], '', 'final', [200, 'succeeded', 'late_result', 1]],
            'F3 fenced' => [$fenced, '', 'final', [200, 'succeeded', 'ran_after_suspension', 1]],
            'F4 cancelled by suspension, offered' => [$cx, '', 'final', [200, 'succeeded', 'ran_after_suspension', 1]],
            'F5 cancelled by suspension, never offered' => [['offered' => 0] + $cx, '', 'final', [409, 'cancelled', 'execution_suspended', 0]],
            'F6 cancelled by user' => [['state' => 'cancelled', 'reason' => 'cancelled_by_user', 'offered' => 1, 'finished_ago' => 30], '', 'final', [409, 'cancelled', 'cancelled_by_user', 0]],
            'F7 result_lost' => [$lost, '', 'final', [200, 'succeeded', 'late_result', 1]],
            'F8 never_started' => [$guess, '', 'final', [200, 'succeeded', 'late_result', 1]],
            'F9 expired' => [['state' => 'expired', 'reason' => 'expired_before_run', 'offered' => 1, 'finished_ago' => 30], '', 'final', [200, 'succeeded', 'late_result', 1]],
            'F10 expired while fenced' => [['state' => 'expired', 'reason' => 'expired_while_fenced', 'offered' => 1, 'finished_ago' => 30], '', 'final', [200, 'succeeded', 'ran_after_suspension', 1]],
            'F11 queued past expiry' => [$q + ['expires_in' => -10], '', 'final', [200, 'succeeded', 'late_result', 1]],
            'F12 succeeded replay' => [['state' => 'succeeded', 'offered' => 1, 'started' => true, 'finished_ago' => 30], '', 'final', [200, 'succeeded', null, 0]],
            'F13 follow-up refused after a 409 (expired)' => [['state' => 'expired', 'reason' => 'expired_before_run', 'offered' => 1, 'finished_ago' => 30], '', 'refused', [200, 'expired', 'expired_before_run', 0]],
            'F14 follow-up refused after a 409 (result_lost)' => [$lost, '', 'refused', [200, 'failed', 'result_lost', 0]],
            'F15 fenced job refused locally' => [$fenced, '', 'refused', [200, 'refused', 'start_not_confirmed', 1]],
            'W1 never_started guess' => [['offered' => 9], '', 'sweep', [null, 'failed', 'never_started']],
            'W2 result_lost guess' => [$q + ['destructive' => 1], '', 'sweep', [null, 'failed', 'result_lost']],
            'W3 result_lost held while the device runs another job' => [$q + ['destructive' => 1], 'B', 'sweep', [null, 'queued', null]],
            'W4 fenced is not swept' => [['offered' => 9] + $fenced, '', 'sweep', [null, 'queued', 'suspended_after_delivery']],
            'W5 expiry' => [$q + ['expires_in' => -10], '', 'sweep', [null, 'expired', 'expired_before_run']],
            'W6 expiry of a fenced job' => [$fenced + ['expires_in' => -10], '', 'sweep', [null, 'expired', 'expired_while_fenced']],
            'W7 destructive held after other activity' => [$q + ['destructive' => 1], 'F', 'sweep', [null, 'queued', null]],
            'W8 destructive guessed after an hour of quiet' => [$q + ['destructive' => 1], 'G', 'sweep', [null, 'failed', 'result_lost']],
            'S6 suspend, old result_lost' => [['finished_ago' => 7200] + $lost, '', 'suspend', [null, 'failed', 'result_lost']],
            'S7 suspend, recent result_lost' => [$lost, '', 'suspend', [null, 'cancelled', 'execution_suspended']],
            'C4 cancel old result_lost' => [['finished_ago' => 7200] + $lost, '', 'cancel', [false, 'failed', 'result_lost']],
            'C5 cancel expired guess' => [$guess + ['expires_in' => -10], '', 'cancel', [false, 'failed', 'never_started']],
            'S1 suspend, never offered' => [['offered' => 0], '', 'suspend', [null, 'cancelled', 'execution_suspended']],
            'S2 suspend, offered' => [$q, '', 'suspend', [null, 'queued', 'suspended_after_delivery']],
            'S3 suspend, guessed' => [$guess, '', 'suspend', [null, 'cancelled', 'execution_suspended']],
            'S4 suspend, guessed and expired' => [$guess + ['expires_in' => -10], '', 'suspend', [null, 'failed', 'never_started']],
            'S5 suspend, running' => [['state' => 'running', 'offered' => 1, 'started' => true], '', 'suspend', [null, 'running', null]],
            'C1 cancel queued' => [$q, '', 'cancel', [true, 'cancelled', 'cancelled_by_user']],
            'C2 cancel guessed' => [$guess, '', 'cancel', [true, 'cancelled', 'cancelled_by_user']],
            'C3 cancel running' => [['state' => 'running', 'offered' => 1, 'started' => true], '', 'cancel', [false, 'running', null]],
            'O1 fenced is never offered' => [$fenced, '', 'offer', [null, 'queued', 'suspended_after_delivery']],
        ];
    }

    /**
     * @param array<string,mixed> $before
     * @param array<int,mixed> $expect
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('cells')]
    public function testEveryRowOfTheJobStateTable(array $before, string $condition, string $event, array $expect): void
    {
        $id = $this->queue();
        $this->setRow($id, $before);
        if ($condition === 'S') {
            $this->assertNotNull($this->h->module->suspensions()->insert('device', $this->dev, $this->h->clientA, 'table', 1));
        }
        if ($condition === 'B') {
            $other = $this->queue();
            $this->setRow($other, ['state' => 'running', 'offered' => 1, 'started' => true]);
        }
        if ($condition === 'F' || $condition === 'G') {
            // another job of the device that ended a moment ago (F) or an hour ago (G): the device is between two jobs
            $other = $this->queue();
            $this->setRow($other, ['state' => 'succeeded', 'offered' => 1, 'started' => true, 'finished_ago' => $condition === 'F' ? 30 : 3600]);
            $this->h->q("UPDATE endpoint_agent_jobs SET started_at = '" . gmdate('Y-m-d H:i:s', time() - ($condition === 'F' ? 60 : 3700)) . "' WHERE job_id = '$other'");
        }
        $post = fn (array $b): array => $this->h->call('POST', 'agent_jobs', ['job_id' => $id, 'attempt' => 1] + $b, $this->tok);
        $http = null;
        $ret = null;
        if ($condition === 'U') {
            $this->h->q('RENAME TABLE rmm_exec_suspensions TO rmm_exec_suspensions_away');
        }
        try {
            switch ($event) {
                case 'run':
                    $http = $post(['state' => 'running'])[0];
                    break;
                case 'runold':
                    $http = $post(['state' => 'running', 'started_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 7200)])[0];
                    $startedAt = (string) $this->h->one("SELECT started_at FROM endpoint_agent_jobs WHERE job_id = '$id'");
                    $this->assertGreaterThan(time() - 120, strtotime($startedAt . ' UTC'), 'the start is stamped by the server');
                    break;
                case 'refused':
                    $http = $post(['state' => 'refused', 'reason' => 'start_not_confirmed', 'output' => 'refused by the agent'])[0];
                    break;
                case 'final':
                    $http = $post(['state' => 'succeeded', 'exit_code' => 0, 'output' => 'ok'])[0];
                    break;
                case 'sweep':
                    $this->h->module->jobs()->sweep();
                    break;
                case 'suspend':
                    $this->assertTrue($this->h->module->suspensionActions()->suspend($this->admin, ['scope_type' => 'device', 'scope_id' => $this->dev, 'reason' => 'table'])->ok);
                    break;
                case 'cancel':
                    $ret = $this->h->module->jobs()->cancel($id, $this->dev, 1);
                    break;
                case 'offer':
                    $this->assertNotNull($this->h->module->suspensions()->insert('device', $this->dev, $this->h->clientA, 'table', 1));
                    $this->h->module->suspensions()->lift(1, 1, 'lifted');
                    $this->h->q("UPDATE endpoint_agent_jobs SET last_offered_at = '2000-01-01 00:00:00' WHERE job_id = '$id'");
                    [, , $j] = $this->h->call('GET', 'agent_jobs', null, $this->tok);
                    $this->assertNotContains($id, array_column($j['jobs'] ?? [], 'job_id'));
                    break;
            }
        } finally {
            if ($condition === 'U') {
                $this->h->q('RENAME TABLE rmm_exec_suspensions_away TO rmm_exec_suspensions');
            }
        }
        if (in_array($event, ['run', 'runold', 'final', 'refused'], true)) {
            $this->assertSame($expect[0], $http, 'answer');
        }
        if ($event === 'cancel') {
            $this->assertSame($expect[0], $ret, 'cancel answer');
        }
        $this->assertSame([$expect[1], $expect[2]], $this->job($id), 'job after');
        if (isset($expect[3])) {
            $this->assertSame($expect[3], $this->outcomeRows($id), 'outcome rows');
        }
    }
}
