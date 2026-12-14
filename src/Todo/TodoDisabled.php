<?php

declare(strict_types=1);

namespace RivetCore\Todo;

/** The `core.todo.enabled` switch is off. @api */
final class TodoDisabled extends \RuntimeException
{
    public function __construct()
    {
        parent::__construct('The to-do list is switched off (' . TodoRules::SETTING_KEY . ').');
    }
}
