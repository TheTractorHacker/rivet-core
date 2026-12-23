<?php

declare(strict_types=1);

namespace RivetCore\Tests\Support;

use RivetCore\Database\DatabaseException;
use RivetCore\Database\DatabaseInterface;
use RivetCore\Database\ExecutionResult;
use RivetCore\Database\TransactionAwareInterface;

/**
 * A stand-in for the database engine: locking the audit chain head fails `$fail` times with the given error, which ends the open transaction as the server does (a lock
 * wait only with innodb_rollback_on_timeout); later statements then commit on their own. `$aware` false: the adapter cannot tell whether a transaction is open.
 */
final class EndingTransactionDatabase implements DatabaseInterface, TransactionAwareInterface
{
    public int $depth = 0;
    /** @var list<string> the INSERTs that are really stored */
    public array $committed = [];
    /** What the server knows, against $depth, what the adapter believes. */
    private bool $open = false;
    /** @var list<string> */
    private array $pending = [];

    public function __construct(private readonly int $code, private readonly string $message, private readonly bool $rollbackOnTimeout = false, private readonly bool $aware = true, public int $fail = 1)
    {
    }

    public function fetchOne(string $sql, array $params = []): ?array
    {
        if (str_contains($sql, 'innodb_rollback_on_timeout')) {
            return ['v' => $this->rollbackOnTimeout ? 1 : 0];
        }
        if (!str_contains($sql, 'audit_chain_head')) {
            return ['audit_id' => 1];
        }
        if ($this->fail > 0) {
            --$this->fail;
            if ($this->code !== 1146 && ($this->code !== 1205 || $this->rollbackOnTimeout)) {
                $this->open = false;
                $this->pending = [];
            }

            throw new DatabaseException($this->message, $this->code);
        }

        return ['head_audit_id' => null, 'head_hash' => str_repeat('0', 64), 'hash_mode' => '', 'key_fp' => ''];
    }

    public function fetchAll(string $sql, array $params = []): array
    {
        return [];
    }

    public function execute(string $sql, array $params = []): ExecutionResult
    {
        if (str_starts_with($sql, 'SET TRANSACTION')) {
            if ($this->open) {
                throw new DatabaseException("Transaction characteristics can't be changed while a transaction is in progress", 1568);
            }
        } elseif (str_starts_with($sql, 'INSERT')) {
            if ($this->open) {
                $this->pending[] = $sql;
            } else {
                $this->committed[] = $sql;
            }
        }

        return new ExecutionResult(1, 1);
    }

    public function transaction(callable $callback): mixed
    {
        if ($this->depth > 0) {
            return $callback();
        }
        $this->depth = 1;
        $this->open = true;
        $this->pending = [];
        try {
            $r = $callback();
            array_push($this->committed, ...$this->pending);

            return $r;
        } finally {
            $this->depth = 0;
            $this->open = false;
            $this->pending = [];
        }
    }

    public function inTransaction(): ?bool
    {
        return $this->aware ? $this->depth > 0 : null;
    }
}
