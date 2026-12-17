<?php

declare(strict_types=1);

namespace RivetCore\Security;

/**
 * Where a finding stands. Only a person (or a provider reporting it gone) moves it off `open`.
 *
 * @api
 */
enum FindingStatus: string
{
    case Open = 'open';
    case Acknowledged = 'acknowledged';
    case Resolved = 'resolved';
    case Ignored = 'ignored';
}
