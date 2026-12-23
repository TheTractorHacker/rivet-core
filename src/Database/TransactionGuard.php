<?php

declare(strict_types=1);

namespace RivetCore\Database;

use RivetCore\Audit\AuditService;

/**
 * What to do when the database ends a transaction by itself: recognise it, never go on in autocommit, and repeat the whole unit where that is safe.
 *
 * @internal
 */
final class TransactionGuard
{
    private const TRIES = 4;

    /**
     * Whole transaction gone: 1213 deadlock, 1020 row changed since the snapshot (MariaDB with innodb_snapshot_isolation, the default since 11.6), 1206 lock table full,
     * and a connection that ended (2006, 2013, 1927, 4031).
     */
    private const ENDING = [1213, 1020, 1206, 2006, 2013, 1927, 4031];

    /**
     * Did this error end the transaction it happened in? A lock wait timeout (1205) rolls back only the statement, unless the server runs with
     * innodb_rollback_on_timeout; the server is asked, and no answer counts as "ended".
     */
    public static function ended(\Throwable $e, DatabaseInterface $db): bool
    {
        if ($e instanceof TransactionLostException || self::repeatable($e)) {
            return true;
        }
        for ($i = 0; $e !== null && $i < 6; $i++, $e = $e->getPrevious()) {
            if (in_array($e->getCode(), self::ENDING, true)) {
                return true;
            }
            if ($e->getCode() === 1205) {
                try {
                    return (int) ($db->fetchOne('SELECT @@innodb_rollback_on_timeout AS v')['v'] ?? 1) !== 0;
                } catch (\Throwable) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * An error after which the same work can simply be done again: the engine chose this transaction as the victim of a deadlock (1213, SQLSTATE 40001), or refused a locked
     * read of a row another connection changed since the snapshot (1020). Looks at the exception and what it wraps; needs no driver class.
     */
    public static function repeatable(\Throwable $e): bool
    {
        for ($i = 0; $e !== null && $i < 6; $i++, $e = $e->getPrevious()) {
            if ($e->getCode() === 1213 || $e->getCode() === '40001') {
                return true;
            }
            if (method_exists($e, 'getSqlState') && $e->getSqlState() === '40001') {
                return true;
            }
            if (stripos($e->getMessage(), 'deadlock found') !== false || ($e->getCode() === 1020 && stripos($e->getMessage(), 'changed since last read') !== false)) {
                return true;
            }
        }

        return false;
    }

    /** What the adapter itself says about an open transaction, without a query; null when it does not say. Ask BEFORE the work: afterwards the transaction may be gone. */
    public static function known(DatabaseInterface $db): ?bool
    {
        return $db instanceof TransactionAwareInterface ? $db->inTransaction() : null;
    }

    /** Whether a transaction is open: {@see known()}, else the probe described at {@see \RivetCore\Rmm\Support\Sql::inTransaction()}. */
    public static function open(DatabaseInterface $db): ?bool
    {
        $known = self::known($db);
        if ($known !== null) {
            return $known;
        }
        try {
            $db->execute('SET TRANSACTION READ WRITE');

            return false;
        } catch (\Throwable $e) {
            return self::has($e, 1568) ? true : null;
        }
    }

    /**
     * Handles an error of a write whose failure is otherwise tolerated: throws {@see TransactionLostException} when it ended a transaction the caller has open.
     *
     * @param bool|null $wasOpen {@see known()} from before the work
     */
    public static function rethrowIfLost(\Throwable $e, DatabaseInterface $db, ?bool $wasOpen): void
    {
        if ($wasOpen !== false && self::ended($e, $db) && ($wasOpen === true || self::joined($db))) {
            throw TransactionLostException::of($e);
        }
    }

    /**
     * For an adapter that does not say it: after the error, does the adapter still think a transaction is open? Its transaction() then only calls the callback, without a
     * BEGIN, so the probe is accepted; otherwise it opens one and the probe is refused.
     */
    private static function joined(DatabaseInterface $db): bool
    {
        try {
            return $db->transaction(static function () use ($db): bool {
                try {
                    $db->execute('SET TRANSACTION READ WRITE');

                    return true;
                } catch (\Throwable $e) {
                    return !self::has($e, 1568);
                }
            });
        } catch (\Throwable) {
            return true;
        }
    }

    /**
     * Runs the work in a transaction and does it again, up to four times in all, after a {@see repeatable()} error. Only the call that OPENS the transaction repeats: inside
     * one that is already open (or when that cannot be told) the work joins it and the error goes up, because the caller's own writes are gone too. The fan-out of audit
     * events is held until the commit, so an attempt that is rolled back announces nothing. The work must be repeatable: no message sent, no counter of the caller raised.
     *
     * @template T
     * @param callable(): T $work
     * @return T
     */
    public static function run(DatabaseInterface $db, callable $work, ?AuditService $audit = null): mixed
    {
        if (self::open($db) !== false) {
            return $db->transaction($work);
        }
        for ($try = 1;; $try++) {
            $audit?->hold();
            $done = false;
            try {
                $result = $db->transaction($work);
                $done = true;

                return $result;
            } catch (\Throwable $e) {
                if ($try >= self::TRIES || !self::repeatable($e)) {
                    throw $e;
                }
            } finally {
                $audit?->release($done);
            }
            usleep(random_int(5000, 40000) * $try);
        }
    }

    private static function has(\Throwable $e, int $code): bool
    {
        for ($i = 0; $e !== null && $i < 4; $i++, $e = $e->getPrevious()) {
            if ($e->getCode() === $code) {
                return true;
            }
        }

        return false;
    }
}
