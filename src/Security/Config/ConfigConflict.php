<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

/**
 * The thing a caller acted on is no longer what it saw: a publish named the hash of a draft body, but the draft has changed since. Nothing was written.
 * A {@see \LogicException}, so the REST layer answers 409 `conflict`; the caller reloads the draft and decides again.
 *
 * @api
 */
final class ConfigConflict extends \LogicException
{
}
