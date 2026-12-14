<?php

declare(strict_types=1);

namespace RivetCore\Todo;

/** The item does not exist, was deleted, or belongs to someone else: the three cases are deliberately indistinguishable. @api */
final class TodoNotFound extends \RuntimeException
{
    public function __construct(public readonly int $itemId)
    {
        parent::__construct('To-do item not found.');
    }
}
