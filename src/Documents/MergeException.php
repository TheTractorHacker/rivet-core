<?php

declare(strict_types=1);

namespace RivetCore\Documents;

/**
 * A template cannot be parsed, or rendering it would break a limit. The message is safe to show to the template author
 * (it names the tag, never a merged value).
 *
 * @api
 */
final class MergeException extends \InvalidArgumentException
{
}
