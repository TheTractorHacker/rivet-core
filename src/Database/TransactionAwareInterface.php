<?php

declare(strict_types=1);

namespace RivetCore\Database;

/**
 * OPTIONAL companion of {@see DatabaseInterface}: an adapter that knows whether a transaction is open on its connection (its own `transaction()` nesting depth, or the
 * driver's state) says so. Core asks it before it repeats work after a deadlock, because repeating is only right when Core itself opened the transaction: inside a
 * transaction the caller already has open, the database has rolled the whole of it back and a second try would run outside it and report success for lost writes.
 * For an adapter that does not implement it the server is asked: `@@in_transaction` on MariaDB; on MySQL a `SET TRANSACTION` with the access mode the session already has, which is
 * refused with error 1568 while a transaction is in progress. An answer that is neither (or an adapter that hides the error) counts as "cannot tell" and nothing is repeated.
 *
 * @api
 */
interface TransactionAwareInterface
{
    /** True while a transaction is open on the connection, false when none is, null when the adapter cannot tell. */
    public function inTransaction(): ?bool;
}
