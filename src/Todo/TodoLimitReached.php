<?php

declare(strict_types=1);

namespace RivetCore\Todo;

/** The owner already has {@see TodoRules::MAX_OPEN} open items. Complete or delete some first. @api */
final class TodoLimitReached extends \RuntimeException
{
    public function __construct()
    {
        parent::__construct('You already have ' . TodoRules::MAX_OPEN . ' open to-do items. Complete or delete some first.');
    }
}
