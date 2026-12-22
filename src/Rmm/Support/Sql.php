<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Support;

use RivetCore\Contracts\ClockInterface;
use RivetCore\Database\DatabaseInterface;

/**
 * The small query helper every RMM service shares (replaces RivetIT's static Db class): row/rows/value/write/insert over a
 * DatabaseInterface, plus the clock-derived UTC strings the endpoint tables store. Every value goes through `?` placeholders.
 *
 * @api
 */
final class Sql
{
    public function __construct(private readonly DatabaseInterface $db, private readonly ClockInterface $clock)
    {
    }

    public function database(): DatabaseInterface
    {
        return $this->db;
    }

    public function clock(): ClockInterface
    {
        return $this->clock;
    }

    /**
     * @param list<mixed> $params
     * @return array<string,mixed>|null
     */
    public function one(string $sql, array $params = []): ?array
    {
        return $this->db->fetchOne($sql, $params);
    }

    /**
     * @param list<mixed> $params
     * @return list<array<string,mixed>>
     */
    public function all(string $sql, array $params = []): array
    {
        return $this->db->fetchAll($sql, $params);
    }

    /**
     * First column of the first row, or null.
     *
     * @param list<mixed> $params
     */
    public function val(string $sql, array $params = []): mixed
    {
        $r = $this->db->fetchOne($sql, $params);

        return $r === null ? null : array_values($r)[0];
    }

    /**
     * Runs a write; returns the affected rows.
     *
     * @param list<mixed> $params
     */
    public function run(string $sql, array $params = []): int
    {
        return max(0, $this->db->execute($sql, $params)->affectedRows);
    }

    /**
     * Runs an INSERT; returns the new AUTO_INCREMENT id.
     *
     * @param list<mixed> $params
     */
    public function insert(string $sql, array $params = []): int
    {
        return (int) $this->db->execute($sql, $params)->insertId;
    }

    /**
     * @template T
     * @param callable(): T $callback
     * @return T
     */
    public function transaction(callable $callback): mixed
    {
        return $this->db->transaction($callback);
    }

    /**
     * Whether a transaction is open on this connection (the caller's own, or one of ours): what the adapter says when it implements
     * {@see \RivetCore\Database\TransactionAwareInterface}, otherwise a probe with `SET TRANSACTION READ WRITE`. That statement can be prepared on MariaDB and MySQL, is
     * refused with error 1568 while a transaction is in progress (the characteristics cannot change then), and is accepted otherwise. True on 1568, false when accepted, null
     * for any other answer (unknown: the caller must not repeat anything).
     *
     * An accepted probe leaves one thing behind: the NEXT transaction of the session is read-write. Every caller of this method opens a transaction of its own right after a
     * `false`, which uses it up, and the work it opens writes anyway; a session whose default is read-only is back to it for the transaction after that.
     */
    public function inTransaction(): ?bool
    {
        if ($this->db instanceof \RivetCore\Database\TransactionAwareInterface && ($known = $this->db->inTransaction()) !== null) {
            return $known;
        }
        try {
            $this->db->execute('SET TRANSACTION READ WRITE');

            return false;
        } catch (\Throwable $e) {
            for ($i = 0; $e !== null && $i < 4; $i++, $e = $e->getPrevious()) {
                if ($e->getCode() === 1568) {
                    return true;
                }
            }

            return null;
        }
    }

    public function time(): int
    {
        return $this->clock->now()->getTimestamp();
    }

    /** The current UTC time as a database datetime. */
    public function utcNow(): string
    {
        return gmdate('Y-m-d H:i:s', $this->time());
    }

    /** UTC database datetime of "now + $seconds" (negative for the past). */
    public function utcAt(int $seconds): string
    {
        return gmdate('Y-m-d H:i:s', $this->time() + $seconds);
    }

    /** Current time as RFC 3339 ("Z"). */
    public function isoNow(): string
    {
        return gmdate('Y-m-d\TH:i:s\Z', $this->time());
    }

    /** Database (UTC) datetime to RFC 3339 ("Z"), or null. */
    public static function iso(?string $utc): ?string
    {
        if ($utc === null || $utc === '') {
            return null;
        }
        $ts = strtotime($utc . ' UTC');

        return $ts === false ? null : gmdate('Y-m-d\TH:i:s\Z', $ts);
    }

    /** Database (UTC) datetime to a Unix timestamp (0 when unparsable). */
    public static function ts(?string $utc): int
    {
        if ($utc === null || $utc === '') {
            return 0;
        }
        $ts = strtotime($utc . ' UTC');

        return $ts === false ? 0 : $ts;
    }
}
