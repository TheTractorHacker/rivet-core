<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Rmm\Exec\ExecAudit;
use RivetCore\Tests\Support\AutomationTestCase;

/**
 * Lane B3: ONE execution audit trail. Every structured `rmm.exec.*` event goes through {@see ExecAudit} (the denials of a run, the suspension events of lane A3, the
 * approval events of lane A2, ...), and the trail exists even when the edition passes no `audit_service`: Core then writes it to `audit_events` itself (unchained).
 */
final class ExecAuditTrailTest extends AutomationTestCase
{
    private int $win = 0;
    private int $lin = 0;

    protected function setUp(): void
    {
        parent::setUp();
        [$this->win] = $this->device('WIN-1');
        [$this->lin] = $this->device('LIN-1', null, 'linux');
        $this->h->q('DELETE FROM audit_events');
    }

    /** @return list<array<string,mixed>> the structured rows of one event, oldest first, metadata decoded */
    private function events(string $event): array
    {
        $out = [];
        foreach ($this->h->rows("SELECT * FROM audit_events WHERE event_type = '" . ExecAudit::PREFIX . $event . "' ORDER BY audit_id") as $r) {
            $r['metadata'] = json_decode((string) $r['metadata_json'], true);
            $out[] = $r;
        }

        return $out;
    }

    public function testRunPermissionDenialsAreStructuredEvenWithoutAnAuditService(): void
    {
        // free-form text without rmm.job.run_script, and a library script without rmm.job.run_saved: both refused and both in the trail
        $r = $this->h->module->technician()->submitJob($this->viewer, $this->lin, ['type' => 'shell', 'script' => 'cat /etc/hostname']);
        $this->assertSame(403, $r->http);
        $r = $this->h->module->scriptActions()->runOnDevice($this->viewer, $this->win, ['library_script_id' => 77]);
        $this->assertSame(403, $r->http);

        $denied = $this->events(ExecAudit::EVENT_DENIED);
        $this->assertCount(2, $denied);
        [$free, $lib] = [$denied[0]['metadata'], $denied[1]['metadata']];
        $this->assertSame(['run_permission', 'rmm.job.run_script', 'free_form', [$this->lin], $this->h->clientA, [$this->h->clientA], 12, 1],
            [$free['reason'], $free['ability'], $free['source'], $free['device_ids'], $free['client_id'], $free['client_ids'], $free['requested_by'], $free['v']]);
        $this->assertSame(['run_permission', 'rmm.job.run_saved', 'library', [$this->win], 77], [$lib['reason'], $lib['ability'], $lib['source'], $lib['device_ids'], $lib['script_id']]);
        $this->assertSame(['12', 'rmm_job', 'denied'], [(string) $denied[0]['actor_user_id'], $denied[0]['entity_type'], $denied[0]['action']]);
        // the free-text lines of before are unchanged
        $lines = array_values(array_filter($this->h->audit->records(), static fn (array $r): bool => $r['action'] === 'Job Denied'));
        $this->assertCount(2, $lines);
        $this->assertStringNotContainsString('cat /etc/hostname', json_encode($this->h->rows('SELECT * FROM audit_events')) . json_encode($lines), 'no script text anywhere');
    }

    public function testSuspensionEventsAndTheRunsTheyRefuseShareTheTrail(): void
    {
        $s = $this->h->module->suspensionActions()->suspend($this->admin, ['scope_type' => 'device', 'scope_id' => $this->lin, 'reason' => 'incident 7']);
        $this->assertSame(201, $s->http);
        $sid = (int) $s->data['suspension']['suspension_id'];
        $r = $this->h->module->technician()->submitJob($this->tech, $this->lin, ['type' => 'shell', 'script' => 'uptime']);
        $this->assertSame([409, 'suspended'], [$r->http, $r->code]);
        $this->assertTrue($this->h->module->suspensionActions()->resume($this->admin, $sid, ['reason' => 'contained'])->ok);

        $sus = $this->events(ExecAudit::EVENT_SUSPENDED)[0];
        $this->assertSame(['suspend', 'rmm_exec_suspension', (string) $sid], [$sus['action'], $sus['entity_type'], $sus['entity_id']]);
        $this->assertSame(['device', $this->lin, [$this->lin], $this->h->clientA, 'incident 7'], [$sus['metadata']['scope_type'], $sus['metadata']['scope_id'], $sus['metadata']['device_ids'],
            $sus['metadata']['client_id'], $sus['metadata']['reason']]);
        $refused = $this->events(ExecAudit::EVENT_RUN_REFUSED);
        $this->assertCount(1, $refused);
        $this->assertSame(['suspended', $sid, 'free_form', [$this->lin], 10, 'shell'], [$refused[0]['metadata']['reason'], $refused[0]['metadata']['suspension_id'], $refused[0]['metadata']['source'],
            $refused[0]['metadata']['device_ids'], $refused[0]['metadata']['requested_by'], $refused[0]['metadata']['job_type']]);
        $res = $this->events(ExecAudit::EVENT_RESUMED)[0];
        $this->assertSame(['resume', 'contained', 'incident 7'], [$res['action'], $res['metadata']['reason'], $res['metadata']['suspended_reason']]);
        $this->assertStringContainsString('Job Refused (Execution Suspended)', (string) json_encode($this->h->audit->records()), 'the free-text line of before');
        $this->assertSame([], array_filter($this->h->rows("SELECT event_type FROM audit_events WHERE event_type NOT LIKE 'rmm.exec.%'")), 'nothing outside the trail');
    }
}
