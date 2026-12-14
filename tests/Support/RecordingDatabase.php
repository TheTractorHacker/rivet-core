<?php

declare(strict_types=1);

namespace RivetCore\Tests\Support;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Database\ExecutionResult;

/** Remembers the SQL text of every statement that reaches the wrapped database. */
final class RecordingDatabase implements DatabaseInterface
{
    /** @var list<string> */
    public array $sql = [];

    public function __construct(private readonly DatabaseInterface $inner)
    {
    }

    public function fetchOne(string $sql, array $params = []): ?array
    {
        $this->sql[] = $sql;

        return $this->inner->fetchOne($sql, $params);
    }

    public function fetchAll(string $sql, array $params = []): array
    {
        $this->sql[] = $sql;

        return $this->inner->fetchAll($sql, $params);
    }

    public function execute(string $sql, array $params = []): ExecutionResult
    {
        $this->sql[] = $sql;

        return $this->inner->execute($sql, $params);
    }

    public function transaction(callable $callback): mixed
    {
        $this->sql[] = 'TRANSACTION';

        return $this->inner->transaction($callback);
    }

    /** @return int statements whose text contains $needle */
    public function count(string $needle): int
    {
        return count(array_filter($this->sql, static fn (string $s): bool => str_contains($s, $needle)));
    }
}
