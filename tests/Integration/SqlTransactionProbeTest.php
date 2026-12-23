<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration;

use PHPUnit\Framework\TestCase;
use RivetCore\Database\DatabaseInterface;
use RivetCore\Database\ExecutionResult;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Tests\Support\MutableClock;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\ScratchDb;

/**
 * Sql::inTransaction() for an adapter that does not say it itself: the probe `SET TRANSACTION READ WRITE` (1568 inside a transaction), and what it leaves behind.
 */
final class SqlTransactionProbeTest extends TestCase
{
    private \mysqli $m;
    private DatabaseInterface $plain;

    protected function setUp(): void
    {
        if (!getenv('RIVETCORE_TEST_DB_NAME') || !str_contains((string) getenv('RIVETCORE_TEST_DB_NAME'), 'scratch')) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME (a scratch database) not set.');
        }
        $m = ScratchDb::connect();
        $this->assertNotNull($m);
        $this->m = $m;
        $this->m->query('CREATE TABLE IF NOT EXISTS rivet_probe_t (a int) ENGINE=InnoDB');
        $this->m->query('DELETE FROM rivet_probe_t');
        $real = new MysqliDatabase($m);
        // an adapter that does NOT implement TransactionAwareInterface: only the three methods
        $this->plain = new class($real) implements DatabaseInterface {
            public function __construct(private readonly DatabaseInterface $inner)
            {
            }

            public function fetchOne(string $sql, array $params = []): ?array
            {
                return $this->inner->fetchOne($sql, $params);
            }

            public function fetchAll(string $sql, array $params = []): array
            {
                return $this->inner->fetchAll($sql, $params);
            }

            public function execute(string $sql, array $params = []): ExecutionResult
            {
                return $this->inner->execute($sql, $params);
            }

            public function transaction(callable $callback): mixed
            {
                return $this->inner->transaction($callback);
            }
        };
    }

    protected function tearDown(): void
    {
        if (isset($this->m)) {
            $this->m->query('SET SESSION TRANSACTION READ WRITE');
            $this->m->query('DROP TABLE IF EXISTS rivet_probe_t');
        }
    }

    public function testTheProbeSaysNoOutsideATransactionAndYesInsideOne(): void
    {
        $sql = new Sql($this->plain, new MutableClock());
        $this->assertFalse($sql->inTransaction());
        $this->plain->transaction(function () use ($sql): void {
            $this->assertTrue($sql->inTransaction(), 'error 1568 means a transaction is in progress');
            $this->assertTrue($sql->inTransaction(), 'and asking again changes nothing');
        });
        $this->assertFalse($sql->inTransaction(), 'the transaction is over');
    }

    public function testAnAnswerThatIsNeitherIsUnknownAndNothingIsRepeatedOnIt(): void
    {
        $broken = new class implements DatabaseInterface {
            public function fetchOne(string $sql, array $params = []): ?array
            {
                return null;
            }

            public function fetchAll(string $sql, array $params = []): array
            {
                return [];
            }

            public function execute(string $sql, array $params = []): ExecutionResult
            {
                throw new \RuntimeException('not supported here', 1295);
            }

            public function transaction(callable $callback): mixed
            {
                return $callback();
            }
        };
        $this->assertNull((new Sql($broken, new MutableClock()))->inTransaction());
    }

    public function testTheProbeLeavesNothingBehindForTheTransactionsAfterTheNextOne(): void
    {
        $sql = new Sql($this->plain, new MutableClock());
        $this->m->query('SET SESSION TRANSACTION READ ONLY');   // an edition whose connections are read-only by default
        $this->assertFalse($sql->inTransaction());
        // the next transaction is the one the caller opens right after the probe: it can write, as the probe says
        $this->plain->transaction(function (): void {
            $this->m->query('INSERT INTO rivet_probe_t VALUES (1)');
        });
        $this->assertSame('1', (string) $this->m->query('SELECT COUNT(*) FROM rivet_probe_t')->fetch_row()[0]);
        // and the one after it is read-only again, as the session was set
        $refused = false;
        $this->m->begin_transaction();
        try {
            $this->m->query('INSERT INTO rivet_probe_t VALUES (2)');
        } catch (\mysqli_sql_exception) {
            $refused = true;
        }
        $this->m->rollback();
        $this->assertTrue($refused, 'the session default is back');
    }
}
