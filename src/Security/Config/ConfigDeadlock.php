<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

/**
 * Tells whether a database failure is the engine choosing this transaction as the victim of a deadlock (error 1213, SQLSTATE 40001, serialization failure),
 * or, on a MariaDB with snapshot isolation (11.6 and later, the default), refusing a locked read of a row another connection changed since this transaction's
 * snapshot (error 1020, "Record has changed since last read"). Both leave nothing written by the transaction, so doing it again from the start is safe.
 * Looks at the exception and what it wraps; needs no driver class.
 *
 * @internal
 */
final class ConfigDeadlock
{
    public static function is(\Throwable $e): bool
    {
        return \RivetCore\Database\TransactionGuard::repeatable($e);
    }
}
