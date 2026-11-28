<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Exec;

/**
 * Thrown from inside a save (a schedule's approval check) when the caller may not run scripts in the execution context: the message is the safe denial reason.
 *
 * @internal
 */
final class ExecDenied extends \RuntimeException
{
    public function __construct(string $reason, public readonly string $context)
    {
        parent::__construct($reason);
    }
}
