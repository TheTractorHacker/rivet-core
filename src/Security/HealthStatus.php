<?php

declare(strict_types=1);

namespace RivetCore\Security;

/** @api */
enum HealthStatus: string
{
    case Ok = 'ok';
    case Degraded = 'degraded';
    case Down = 'down';
    case Unknown = 'unknown';
}
