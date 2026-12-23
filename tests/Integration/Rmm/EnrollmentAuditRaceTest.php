<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use PHPUnit\Framework\Attributes\DataProvider;
use RivetCore\Audit\AuditChainWriter;
use RivetCore\Audit\AuditService;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Migration\MigrationRunner;
use RivetCore\Rmm\Enrollment\EnrollmentService;
use RivetCore\Support\NullRequestContext;
use RivetCore\Testing\InMemoryRmmAudit;
use RivetCore\Tests\Support\AuditInterference;
use RivetCore\Tests\Support\RmmHarness;
use RivetCore\Tests\Support\RmmTestCase;

/** An enrollment whose audit row loses the race for the hash chain is done again, and nothing of the lost attempt is left or announced. */
final class EnrollmentAuditRaceTest extends RmmTestCase
{
    private AuditInterference $db;
    /** @var list<string> what the audit events set off */
    private array $announced = [];

    protected function makeHarness(): RmmHarness
    {
        $this->db = new AuditInterference();
        $service = new AuditService($this->db, new NullRequestContext(), function (string $type, ?int $by, ?string $entity, ?string $id, string $action): void {
            $this->announced[] = $action;
        }, new AuditChainWriter($this->db));
        // the edition writes the module's audit lines through the chained service
        $audit = new class($service) extends InMemoryRmmAudit {
            public function __construct(private readonly AuditService $service)
            {
            }

            public function record(string $action, string $description, int $clientId, int $entityId): void
            {
                $this->service->log('rmm', null, 'client', $clientId, $action, $description);
            }
        };
        $h = new RmmHarness(options: ['audit_service' => $service], audit: $audit);
        $this->db->connect($h->mysqli, $h->db);
        (new MigrationRunner($h->db, CoreMigrations::all(), $h->clock))->run();
        $h->q('DELETE FROM audit_events');

        return $h;
    }

    /** @return iterable<string,array{string}> */
    public static function modes(): iterable
    {
        yield 'another request wrote an audit row' => [AuditInterference::MODE_OTHER];
        yield 'deadlock victim' => [AuditInterference::MODE_DEADLOCK];
    }

    #[DataProvider('modes')]
    public function testAReinstallIsEnrolledAllTheSame(string $mode): void
    {
        $this->h->enable();
        $token = $this->h->token(null, 24, 60);
        $this->h->asset(['name' => 'PC', 'serial' => 'SER-RACE']);
        $pc = $this->h::device(['hostname' => 'PC', 'serial' => 'SER-RACE']);
        $old = (int) $this->h->enroll($token, $pc)[2]['device_id'];
        $ended = [];
        $this->h->module->enrollment()->onCredentialEnded(static function (int $id) use (&$ended): void {
            $ended[] = $id;
        });
        $again = fn (string $host): array => $this->h->enroll($token, $this->h::device(['machine_guid' => $pc['machine_guid'], 'serial' => null, 'hostname' => $host]));
        $ids = [];
        for ($i = 0; $i <= EnrollmentService::REINSTALL_PENDING_MAX; ++$i) {   // the last one also drops the oldest: two audit rows in one transaction
            [$used, $rows] = [(int) $this->h->one('SELECT SUM(use_count) FROM endpoint_agent_enrollment_tokens'), (int) $this->h->one("SELECT COUNT(*) FROM audit_events WHERE event_type = 'rmm'")];
            $this->db->mode = $mode;
            $this->db->times = 1;
            $this->db->hits = 0;
            $this->announced = [];
            [$code, , $j] = $again("RI-$i");
            $this->assertSame([201, 1], [$code, $this->db->hits], "enrollment $i");
            $ids[] = (int) $j['device_id'];
            $this->assertSame(200, $this->h->checkin((string) $j['device_token'])[0], 'the token of the last attempt is the valid one');
            $this->assertSame($used + 1, (int) $this->h->one('SELECT SUM(use_count) FROM endpoint_agent_enrollment_tokens'), 'the enrollment token is used once');
            $last = $i === EnrollmentService::REINSTALL_PENDING_MAX;
            $this->assertSame([...($last ? ['Reinstall Dropped'] : []), 'Reinstall Held', 'Enrolled'], $this->announced, 'announced once');
            $this->assertSame($rows + count($this->announced), (int) $this->h->one("SELECT COUNT(*) FROM audit_events WHERE event_type = 'rmm'"), 'stored once');
        }
        $this->assertSame(count($ids) + 1, (int) $this->h->one('SELECT COUNT(*) FROM endpoint_agent_devices'), 'nothing is left of the lost attempts');
        $this->assertSame([$ids[0]], array_values(array_unique($ended)));
        $this->assertSame('linked', $this->h->one("SELECT link_state FROM endpoint_agent_devices WHERE device_id = $old"));
        $this->assertSame(0, (int) $this->h->one('SELECT COUNT(*) FROM audit_events WHERE row_hash IS NULL'));
    }

    /** The signal that a credential ended goes out once, after the commit of the attempt that counts. */
    public function testTheEndedCredentialIsSignalledOnceAfterTheCommit(): void
    {
        $this->h->enable();
        $behind = new \RivetCore\Rmm\Store\Postgres\Guard\WriteBehind();
        $db = new \RivetCore\Rmm\Support\TrackedDatabase($this->h->db, $behind);
        [$tries, $sent] = [0, []];
        \RivetCore\Database\TransactionGuard::run($db, function () use ($behind, &$tries, &$sent): void {
            $behind->defer(static function () use (&$sent, &$tries): void {
                $sent[] = $tries;
            });
            if (++$tries === 1) {
                $this->h->mysqli->rollback();

                throw new \RivetCore\Database\DatabaseException('Deadlock found', 1213);
            }
        });
        $this->assertSame([2], $sent);
    }
}
