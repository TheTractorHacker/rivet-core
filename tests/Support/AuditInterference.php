<?php

declare(strict_types=1);

namespace RivetCore\Tests\Support;

use RivetCore\Audit\AuditChainWriter;
use RivetCore\Audit\AuditService;
use RivetCore\Database\DatabaseException;
use RivetCore\Database\DatabaseInterface;
use RivetCore\Database\ExecutionResult;
use RivetCore\Database\TransactionAwareInterface;
use RivetCore\Support\NullRequestContext;

/**
 * The database an AuditService writes through, with trouble on demand: just before the audit chain head is locked inside a transaction, either another connection
 * commits a chained audit row (MODE_OTHER: on MariaDB with innodb_snapshot_isolation the lock then fails with 1020 and the transaction is gone), or the engine
 * picks this transaction as a deadlock victim (MODE_DEADLOCK: rolled back, 1213; the same on every server).
 */
final class AuditInterference implements DatabaseInterface, TransactionAwareInterface
{
    public const MODE_OTHER = 'another connection writes an audit row';
    public const MODE_DEADLOCK = 'deadlock victim';

    public ?MysqliDatabase $inner = null;
    public ?\mysqli $mysqli = null;
    public string $mode = self::MODE_OTHER;
    /** How many more times it happens. */
    public int $times = 0;
    /** How often it happened. */
    public int $hits = 0;
    private ?AuditService $other = null;

    public function connect(\mysqli $m, MysqliDatabase $db): void
    {
        $this->mysqli = $m;
        $this->inner = $db;
    }

    public function fetchOne(string $sql, array $params = []): ?array
    {
        if ($this->times > 0 && str_contains($sql, 'audit_chain_head') && str_contains($sql, 'FOR UPDATE') && $this->db()->inTransaction()) {
            --$this->times;
            ++$this->hits;
            if ($this->mode === self::MODE_DEADLOCK) {
                $this->mysqli?->rollback();

                throw new DatabaseException('Deadlock found when trying to get lock; try restarting transaction', 1213);
            }
            if ($this->other === null) {
                $db = new MysqliDatabase(ScratchDb::connect() ?? throw new \LogicException('no connection'));
                $this->other = new AuditService($db, new NullRequestContext(), null, new AuditChainWriter($db));
            }
            $this->other->log('test.other', null, null, null, 'other', 'somebody else');
        }

        return $this->db()->fetchOne($sql, $params);
    }

    public function fetchAll(string $sql, array $params = []): array
    {
        return $this->db()->fetchAll($sql, $params);
    }

    public function execute(string $sql, array $params = []): ExecutionResult
    {
        return $this->db()->execute($sql, $params);
    }

    public function transaction(callable $callback): mixed
    {
        return $this->db()->transaction($callback);
    }

    public function inTransaction(): ?bool
    {
        return $this->db()->inTransaction();
    }

    private function db(): MysqliDatabase
    {
        return $this->inner ?? throw new \LogicException('connect() first');
    }
}
