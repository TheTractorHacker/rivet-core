<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv;

/**
 * Where a quarantined file stands. `false_positive` is a restore that was recorded as a mistake of the scanner (the file went back); `deleted` is gone for good.
 *
 * @api
 */
enum QuarantineStatus: string
{
    case Quarantined = 'quarantined';
    case Restored = 'restored';
    case FalsePositive = 'false_positive';
    case Deleted = 'deleted';
}
