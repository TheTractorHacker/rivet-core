<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RivetCore\Audit\AuditChainWriter;
use RivetCore\Audit\AuditService;
use RivetCore\Database\DatabaseInterface;
use RivetCore\Database\ExecutionResult;
use RivetCore\Database\TransactionGuard;
use RivetCore\Database\TransactionLostException;
use RivetCore\Rmm\Store\Postgres\Guard\WriteBehind;
use RivetCore\Rmm\Support\TrackedDatabase;
use RivetCore\Support\NullRequestContext;
use RivetCore\Tests\Support\EndingTransactionDatabase;

/** An audit write that fails is tolerated, except when the database ended the caller's transaction with it. */
final class AuditServiceLostTransactionTest extends TestCase
{
    private string|false $log = false;

    protected function setUp(): void
    {
        $this->log = ini_set('error_log', '/dev/null');
    }

    protected function tearDown(): void
    {
        ini_set('error_log', (string) $this->log);
    }

    private function audit(DatabaseInterface $db, ?\Closure $after = null): AuditService
    {
        return new AuditService($db, new NullRequestContext(), $after, new AuditChainWriter($db));
    }

    /** @return iterable<string,array{int,string,bool,bool}> code, message, innodb_rollback_on_timeout, whether the transaction is gone */
    public static function errors(): iterable
    {
        yield 'deadlock' => [1213, 'Deadlock found', false, true];
        yield 'row changed since the snapshot' => [1020, "Record has changed since last read in table 'audit_chain_head'", false, true];
        yield 'connection gone' => [2006, 'MySQL server has gone away', false, true];
        yield 'lock wait, the statement only' => [1205, 'Lock wait timeout exceeded', false, false];
        yield 'lock wait, the whole transaction' => [1205, 'Lock wait timeout exceeded', true, true];
        yield 'no chain table' => [1146, "Table 'audit_chain_head' doesn't exist", false, false];
    }

    #[DataProvider('errors')]
    public function testInsideATransaction(int $code, string $message, bool $rollbackOnTimeout, bool $gone): void
    {
        foreach ([true, false] as $aware) {
            $db = new EndingTransactionDatabase($code, $message, $rollbackOnTimeout, $aware);
            $went = false;
            try {
                $db->transaction(function () use ($db, &$went): void {
                    $db->execute('INSERT work');
                    $this->audit($db)->log('t', null, null, null, 'a');
                    $went = true;
                });
                $this->assertFalse($gone);
            } catch (TransactionLostException $e) {
                $this->assertTrue($gone);
                $this->assertSame($code, $e->getCode());
            }
            $this->assertSame(!$gone, $went);
            $this->assertCount($gone ? 0 : 2, $db->committed, $aware ? 'adapter that knows its state' : 'adapter that does not');
        }
    }

    #[DataProvider('errors')]
    public function testOutsideATransactionTheEventIsStoredUnchained(int $code, string $message, bool $rollbackOnTimeout, bool $gone): void
    {
        foreach ([true, false] as $aware) {
            $db = new EndingTransactionDatabase($code, $message, $rollbackOnTimeout, $aware);
            $this->audit($db)->log('t', null, null, null, 'a');
            $this->assertCount(1, $db->committed, $gone ? "no transaction of a caller was lost" : "a tolerated failure");
        }
    }

    public function testTheFanOutWaitsForTheCommitAndARepeatedAttemptAnnouncesOnce(): void
    {
        $db = new EndingTransactionDatabase(1213, 'Deadlock found', fail: 0);
        $seen = [];
        $audit = $this->audit($db, function (string $type) use (&$seen, $db): void {
            $seen[] = [$type, $db->depth];
        });
        $tries = 0;
        TransactionGuard::run($db, function () use ($audit, $db, &$tries, &$seen): void {
            ++$tries;
            $audit->log('first', null, null, null, 'a');
            $db->fail = $tries === 1 ? 1 : 0;
            $audit->log('second', null, null, null, 'a');
            $this->assertSame([], $seen);
        }, $audit);
        $this->assertSame(2, $tries);
        $this->assertSame([['first', 0], ['second', 0]], $seen);
        $audit->log('alone', null, null, null, 'a');
        $this->assertSame(['alone', 0], $seen[2] ?? null, 'nothing is held outside a transaction');
    }

    /** Code between the failed query and the commit that treats a failure as unimportant cannot turn it into a success. */
    public function testASwallowedErrorStillFailsTheWholeTransaction(): void
    {
        foreach ([false, true] as $viaAudit) {
            $raw = new EndingTransactionDatabase(1213, 'Deadlock found');
            $audit = $this->audit($raw);
            $db = new TrackedDatabase($raw, new WriteBehind(), $audit);
            $reached = false;
            try {
                $db->transaction(function () use ($db, $audit, $viaAudit, &$reached): void {
                    $db->execute('INSERT work');
                    try {
                        $viaAudit ? $audit->log('t', null, null, null, 'a') : $db->fetchOne('SELECT head_hash FROM audit_chain_head FOR UPDATE');
                    } catch (\Throwable) {
                        // not important
                    }
                    $reached = true;
                });
                $this->fail('a transaction that is gone was committed');
            } catch (TransactionLostException) {
                $this->assertTrue($reached);
            }
            $this->assertSame([], $raw->committed);
            $db->transaction(fn (): ExecutionResult => $db->execute('INSERT later'));
            $this->assertSame(['INSERT later'], $raw->committed, 'the next transaction is not affected');
        }
    }
}
