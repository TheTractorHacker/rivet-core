<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/**
 * A Wazuh call failed (unreachable, TLS refused, bad credentials, unexpected answer). The message is safe to show: it never holds a URL with
 * credentials, a token or a password.
 *
 * @api
 */
final class WazuhException extends \RuntimeException
{
    public const UNREACHABLE = 1;
    public const TLS = 2;
    public const AUTH = 3;
    public const REFUSED = 4;
    public const PROTOCOL = 5;
    /** A sync of that connection is running, or ran a moment ago: nothing was done. */
    public const BUSY = 6;
    /** The Indexer has no index of that name (404): not an outage, but not "nothing is reported" either. */
    public const NOT_FOUND = 7;
    /** The manager or Indexer did not answer within the time a page request may wait ({@see BudgetedWazuhTransport}). */
    public const TIMEOUT = 8;
    /** A page request used up its time before this call: the manager was not asked at all (nothing is known about it). */
    public const SKIPPED = 9;

    /**
     * For {@see TIMEOUT}: false when the call was cut short by the request's overall time and so got less than its own share. That says nothing about the
     * manager, so nothing pauses or marks it.
     */
    public bool $fullShare = true;
}
