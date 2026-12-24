<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RivetCore\Audit\AuditChainResult;
use RivetCore\Audit\AuditChainVerifier;
use RivetCore\Audit\AuditChainWriter;
use RivetCore\Audit\AuditService;
use RivetCore\Database\DatabaseException;
use RivetCore\Database\DatabaseInterface;
use RivetCore\Database\ExecutionResult;
use RivetCore\Database\TransactionLostException;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Migration\MigrationRunner;
use RivetCore\Rmm\Store\Postgres\Guard\WriteBehind;
use RivetCore\Rmm\Support\TrackedDatabase;
use RivetCore\Support\NullRequestContext;
use RivetCore\Tests\Support\FixedClock;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\ScratchDb;

/** The audit service with an adapter object of its own on the connection of the caller, as an edition may wire it: that object does not know the caller's transaction. */
final class AuditOwnAdapterTest extends TestCase
{
    private \mysqli $m;
    private string|false $log = false;
    /** Called before the audit adapter runs a statement. */
    private ?\Closure $trouble = null;

    protected function setUp(): void
    {
        if (!str_contains((string) getenv('RIVETCORE_TEST_DB_NAME'), 'scratch')) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME (a scratch database) not set.');
        }
        $this->log = ini_set('error_log', '/dev/null');
        $this->m = ScratchDb::connect() ?? throw new \LogicException('no connection');
        foreach (['audit_events', 'audit_chain_head', 'audit_chain_checkpoint', 'webhook_deliveries', 'integration_jobs', 'rivet_core_migrations', 'rivet_audit_work'] as $t) {
            $this->m->query("DROP TABLE IF EXISTS $t");
        }
        (new MigrationRunner(new MysqliDatabase($this->m), CoreMigrations::all(), new FixedClock()))->run();
        $this->m->query('CREATE TABLE rivet_audit_work (n int) ENGINE=InnoDB');
    }

    protected function tearDown(): void
    {
        if (isset($this->m)) {
            ini_set('error_log', (string) $this->log);
            $this->m->query('DROP TABLE IF EXISTS rivet_audit_work');
        }
    }

    /** An adapter with only the methods of DatabaseInterface. */
    private function plain(): DatabaseInterface
    {
        return new class(new MysqliDatabase($this->m), fn (string $sql) => $this->trouble?->__invoke($sql)) implements DatabaseInterface {
            public function __construct(private readonly DatabaseInterface $inner, private readonly \Closure $before)
            {
            }

            public function fetchOne(string $sql, array $params = []): ?array
            {
                ($this->before)($sql);

                return $this->inner->fetchOne($sql, $params);
            }

            public function fetchAll(string $sql, array $params = []): array
            {
                ($this->before)($sql);

                return $this->inner->fetchAll($sql, $params);
            }

            public function execute(string $sql, array $params = []): ExecutionResult
            {
                ($this->before)($sql);

                return $this->inner->execute($sql, $params);
            }

            public function transaction(callable $callback): mixed
            {
                return $this->inner->transaction($callback);
            }
        };
    }

    private function audit(bool $aware, bool $chain, ?\Closure $after = null): AuditService
    {
        $db = $aware ? new MysqliDatabase($this->m) : $this->plain();

        return new AuditService($db, new NullRequestContext(), $after, $chain ? new AuditChainWriter($db) : null);
    }

    private function work(int $n): void
    {
        $this->m->query("INSERT INTO rivet_audit_work VALUES ($n)");
    }

    /** @return array{list<int>,int} the work and the number of audit rows another connection sees */
    private function stored(): array
    {
        $other = ScratchDb::connect() ?? throw new \LogicException('no connection');

        return [array_map(intval(...), array_column($other->query('SELECT n FROM rivet_audit_work ORDER BY n')->fetch_all(MYSQLI_ASSOC), 'n')), (int) $other->query('SELECT COUNT(*) FROM audit_events')->fetch_row()[0]];
    }

    /** Runs the work in a transaction of Core, of the edition's adapter, or of a plain BEGIN. */
    private function inTransaction(string $owner, AuditService $audit, \Closure $work): void
    {
        if ($owner === 'begin') {
            $this->m->begin_transaction();
            try {
                $work();
                $this->m->commit();
            } catch (\Throwable $e) {
                $this->m->rollback();

                throw $e;
            }

            return;
        }
        $db = $this->plain();
        ($owner === 'core' ? new TrackedDatabase($db, new WriteBehind(), $audit) : $db)->transaction($work);
    }

    /** @return iterable<string,array{string,bool,bool}> who opened the transaction, whether the audit adapter knows its own state, hash chain */
    public static function wiring(): iterable
    {
        foreach (['core', 'edition', 'begin'] as $owner) {
            foreach (['plain adapter' => false, 'adapter that knows its own state' => true] as $name => $aware) {
                yield "$owner, $name" => [$owner, $aware, false];
                yield "$owner, $name, chain" => [$owner, $aware, true];
            }
        }
    }

    #[DataProvider('wiring')]
    public function testTheAuditRowBelongsToTheCallersTransaction(string $owner, bool $aware, bool $chain): void
    {
        $audit = $this->audit($aware, $chain);
        try {
            $this->inTransaction($owner, $audit, function () use ($audit): void {
                $this->work(1);
                $audit->log('t', null, null, null, 'a');
                $this->work(2);
                $this->assertSame([[], 0], $this->stored(), 'nothing is committed before the caller does');

                throw new \DomainException('undo');
            });
        } catch (\DomainException) {
        }
        $this->assertSame([[], 0], $this->stored(), 'rolled back');
        $this->inTransaction($owner, $audit, function () use ($audit): void {
            $this->work(3);
            $audit->log('t', null, null, null, 'a');
            $audit->log('t', null, null, null, 'b');
        });
        $audit->log('t', null, null, null, 'outside');
        $this->assertSame([[3], 3], $this->stored());
        if ($chain) {
            $r = (new AuditChainVerifier(new MysqliDatabase($this->m)))->verify();
            $this->assertSame([AuditChainResult::OK, 3], [$r->status, $r->chained], $r->reason);
        }
    }

    #[DataProvider('wiring')]
    public function testALostTransactionIsNoticed(string $owner, bool $aware, bool $chain): void
    {
        $audit = $this->audit(false, $chain);   // the error is made in the plain adapter
        $this->trouble = function (string $sql) use ($chain): void {
            if (str_starts_with($sql, $chain ? 'SELECT head_audit_id' : 'INSERT INTO audit_events')) {
                $this->trouble = null;
                $this->m->rollback();   // what the engine does with the victim of a deadlock

                throw new DatabaseException('Deadlock found when trying to get lock; try restarting transaction', 1213);
            }
        };
        try {
            $this->inTransaction($owner, $audit, function () use ($audit): void {
                $this->work(1);
                try {
                    $audit->log('t', null, null, null, 'a');
                } catch (TransactionLostException $e) {
                    throw $e;
                } catch (\Throwable) {
                    // an audit failure is unimportant to many callers
                }
                $this->work(2);
            });
            $this->fail('reported as a success');
        } catch (TransactionLostException $e) {
            $this->assertSame(1213, $e->getCode());
        }
        $this->assertSame([[], 0], $this->stored());
    }

    /** What the audit event sets off (a webhook, a rule) may fail on a connection of its own: the caller's transaction is still there. */
    #[DataProvider('wiring')]
    public function testAFailureOnAnotherConnectionNeitherEndsNorCommitsTheTransaction(string $owner, bool $aware, bool $chain): void
    {
        $audit = $this->audit($aware, $chain, static function (): void {
            throw new DatabaseException('MySQL server has gone away', 2006);
        });
        $reached = false;
        try {
            $this->inTransaction($owner, $audit, function () use ($audit, &$reached): void {
                $this->work(1);
                $audit->log('t', null, null, null, 'a');
                $reached = true;

                throw new \DomainException('undo');
            });
        } catch (\DomainException) {
        }
        $this->assertTrue($reached);
        $this->assertSame([[], 0], $this->stored());
    }
}
