<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Support;

use RivetCore\Audit\AuditService;
use RivetCore\Database\DatabaseInterface;
use RivetCore\Database\ExecutionResult;
use RivetCore\Database\TransactionAwareInterface;
use RivetCore\Database\TransactionGuard;
use RivetCore\Database\TransactionLostException;
use RivetCore\Rmm\Store\Postgres\Guard\WriteBehind;

/**
 * The control database the module was given, with two additions. It tells a {@see WriteBehind} (and the audit service, for its fan-out) when a transaction opens and when its
 * outermost level ends, so history writes to a hot store in ANOTHER database, signals and webhooks wait for the commit. And it remembers when an error ENDED the open
 * transaction: many places treat a failed query as unimportant and go on, which after such an error would write the rest in autocommit and "commit" it as a success. Every
 * further statement of that transaction, and its commit, then fails with {@see TransactionLostException}, so the unit fails (or is repeated) as a whole.
 * Everything else is passed through unchanged.
 *
 * @internal
 */
final class TrackedDatabase implements DatabaseInterface, TransactionAwareInterface
{
    private int $depth = 0;
    private ?TransactionLostException $lost = null;

    public function __construct(private readonly DatabaseInterface $inner, private readonly WriteBehind $behind, private readonly ?AuditService $audit = null)
    {
    }

    public function fetchOne(string $sql, array $params = []): ?array
    {
        return $this->watched(fn (): ?array => $this->inner->fetchOne($sql, $params));
    }

    public function fetchAll(string $sql, array $params = []): array
    {
        return $this->watched(fn (): array => $this->inner->fetchAll($sql, $params));
    }

    public function execute(string $sql, array $params = []): ExecutionResult
    {
        return $this->watched(fn (): ExecutionResult => $this->inner->execute($sql, $params));
    }

    public function transaction(callable $callback): mixed
    {
        $this->behind->enter();
        $this->audit?->hold(function (TransactionLostException $e): void {
            $this->lost ??= $this->depth > 0 ? $e : null;
        });
        ++$this->depth;
        $done = false;
        try {
            $result = $this->inner->transaction(function () use ($callback): mixed {
                $value = $callback();
                if ($this->lost !== null) {
                    throw $this->lost;
                }

                return $value;
            });
            $done = true;
        } finally {
            if (--$this->depth === 0) {
                $this->lost = null;
            }
            $this->behind->leave($done);
            $this->audit?->release($done);
        }

        return $result;
    }

    public function inTransaction(): ?bool
    {
        return $this->inner instanceof TransactionAwareInterface ? $this->inner->inTransaction() : null;
    }

    /**
     * @template T
     * @param \Closure():T $query
     * @return T
     */
    private function watched(\Closure $query): mixed
    {
        if ($this->depth === 0) {
            return $query();
        }
        if ($this->lost !== null) {
            throw $this->lost;
        }
        try {
            return $query();
        } catch (\Throwable $e) {
            if (TransactionGuard::ended($e, $this->inner)) {
                $this->lost = TransactionLostException::of($e);
            }

            throw $e;
        }
    }
}
