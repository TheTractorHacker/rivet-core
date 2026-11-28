<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Exec;

/**
 * Thrown from inside a save (the `$needsApproval` check {@see \RivetCore\Rmm\Technician\ScriptActions::saveSchedule()} passes to
 * {@see \RivetCore\Rmm\Scripts\ScheduleService::save()}) when the caller may not run scripts in the execution context: the message is the safe denial
 * reason and `$context` the context that was refused. Nothing was written when it is thrown.
 *
 * @api
 */
final class ExecDenied extends \RuntimeException
{
    public function __construct(string $reason, public readonly string $context)
    {
        parent::__construct($reason);
    }
}
