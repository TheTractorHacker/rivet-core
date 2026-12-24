<?php

declare(strict_types=1);

namespace RivetCore\Database;

/**
 * The database ended the open transaction because of an error (a deadlock, a locked row that changed since the snapshot, a lost connection): everything written in it so
 * far is gone, and a statement run now would be committed on its own. Whoever opened the transaction has to start again or give up; code in between must let this exception
 * pass, also where it otherwise treats a failure as unimportant. The original error is `getPrevious()`, its code is kept.
 *
 * @api
 */
final class TransactionLostException extends DatabaseException
{
    /** @internal */
    public static function of(\Throwable $e): self
    {
        return $e instanceof self ? $e : new self('The database ended the transaction: ' . $e->getMessage(), (int) $e->getCode(), $e);
    }
}
