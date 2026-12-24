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
        return self::known($db) ?? self::probe($db);
    }

    /**
     * Whether a transaction may be open on the CONNECTION, whoever opened it: another adapter object on the same connection knows only its own. The question ends nothing and
     * changes nothing ({@see probe()}). Never ask with a BEGIN, which commits what is open. Any other error counts
     * as "may be open".
     */
    public static function maybeOpen(DatabaseInterface $db): bool
    {
        return self::known($db) === true || self::probe($db) !== false;
    }

    /**
     * Handles an error of a write whose failure is otherwise tolerated: throws {@see TransactionLostException} when it ended the transaction that was open.
     *
     * @param bool $wasOpen {@see maybeOpen()} from before the work
     */
    public static function rethrowIfLost(\Throwable $e, DatabaseInterface $db, bool $wasOpen): void
    {
        // The server is asked again: the error may come from another connection (a webhook, a rule), and then the transaction is still there.
        if ($wasOpen && self::ended($e, $db) && self::probe($db) !== true) {
            throw TransactionLostException::of($e);
        }
    }

    /** @var \WeakMap<DatabaseInterface,true>|null the databases without `@@in_transaction` (MySQL) */
    private static ?\WeakMap $noVariable = null;

    /**
     * What the server says about the connection: true, false, or null when there is no clear answer. MariaDB has a variable for it. MySQL has none: there a statement that sets
     * the access mode of the next transaction is refused inside one; it repeats the mode the session has, so a read only session stays read only.
     */
    private static function probe(DatabaseInterface $db): ?bool
    {
        self::$noVariable ??= new \WeakMap();
        if (!isset(self::$noVariable[$db])) {
            try {
                $v = $db->fetchOne('SELECT @@in_transaction AS in_transaction')['in_transaction'] ?? null;
                if ($v !== null) {
                    return (int) $v !== 0;
                }
                self::$noVariable[$db] = true;
            } catch (\Throwable $e) {
                if (self::has($e, 1193)) {
                    self::$noVariable[$db] = true;
                }
            }
        }
        $readOnly = false;
        foreach (['transaction_read_only', 'tx_read_only'] as $name) {   // the second is the older name
            try {
                $readOnly = (int) ($db->fetchOne("SELECT @@session.$name AS read_only")['read_only'] ?? 0) !== 0;
                break;
            } catch (\Throwable) {
                // not known here; a lost connection fails below too
            }
        }
        try {
            $db->execute('SET TRANSACTION READ ' . ($readOnly ? 'ONLY' : 'WRITE'));

            return false;
        } catch (\Throwable $e) {
            return self::has($e, 1568) ? true : null;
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
