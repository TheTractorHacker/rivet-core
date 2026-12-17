<?php

declare(strict_types=1);

namespace RivetCore\Security;

/**
 * How serious a finding is, lowest first. Providers map their own scales onto these five.
 *
 * @api
 */
enum Severity: string
{
    case Info = 'info';
    case Low = 'low';
    case Medium = 'medium';
    case High = 'high';
    case Critical = 'critical';

    /** 0 (info) to 4 (critical), for sorting and thresholds. */
    public function rank(): int
    {
        return match ($this) {
            self::Info => 0,
            self::Low => 1,
            self::Medium => 2,
            self::High => 3,
            self::Critical => 4,
        };
    }
}
