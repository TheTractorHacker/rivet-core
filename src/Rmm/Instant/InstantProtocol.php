<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Instant;

/**
 * The names and limits of instant job delivery (docs/rmm/INSTANT_JOBS.md). No dependencies: the always-on process loads this file without an autoloader.
 *
 * @internal
 */
final class InstantProtocol
{
    /** What an agent announces, and what the server lists in `features` when it offers the signal. */
    public const CAP = 'instant:jobs';
    /** The sub-switch (default off). */
    public const FEATURE = 'instant_jobs';
    /** The last path segment the agent asks for (`/api/v1/agent_instant`); the web server hands it to the process, never to PHP-FPM. */
    public const ENDPOINT = 'agent_instant';

    /** Seconds one request is held without a signal. Below the 60 s most proxies allow and the 100 s of Cloudflare. */
    public const HOLD_DEFAULT_S = 50;
    public const HOLD_MIN_S = 10;
    public const HOLD_MAX_S = 55;

    /** A ticket lives at least this long, and at most TICKET_MAX_S: long enough to reach the next check-in, which brings a new one. */
    public const TICKET_MIN_S = 900;
    public const TICKET_MAX_S = 18000;

    /** One request head may be this large and must be complete within HEAD_TIMEOUT_S. */
    public const HEAD_MAX_BYTES = 8192;
    public const HEAD_TIMEOUT_S = 3;
    /** Connections without a complete request head. They have their own small pool; one more closes the oldest, and none of them takes an agent's place. */
    public const PENDING_MAX = 50;
    /** A signal is remembered this long, for an agent that was between two requests when it came, or whose turn has not come in a run on the whole fleet. */
    public const MEMORY_S = 600;
    /** Most connections one process may hold: PHP's stream_select() cannot watch a descriptor above 1023. */
    public const PER_PROCESS_MAX = 900;
    /** Requests of one device: a burst, then one per this many seconds. */
    public const DEVICE_BURST = 20;
    public const DEVICE_REFILL_S = 2.0;
    /** Held requests of one device in one process; one more closes the oldest. */
    public const DEVICE_HELD_MAX = 2;

    /** The process writes its state this often; older than STATUS_FRESH_S means it is not running. */
    public const STATUS_EVERY_S = 5;
    public const STATUS_FRESH_S = 20;
    /** Tickets are still handed out this long after the process was last seen, so a restart does not switch the fleet off. */
    public const OFFER_GRACE_S = 600;

    /** Device ids in one message to the process. */
    public const IDS_PER_MESSAGE = 500;
    public const MESSAGE_MAX_BYTES = 16384;
}
