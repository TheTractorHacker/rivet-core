<?php

declare(strict_types=1);

namespace RivetCore\Documents;

/**
 * A change the version life cycle does not allow: editing or re-publishing a published or archived version, a second open
 * draft, publishing into an archived template. Nothing was changed.
 *
 * @api
 */
final class VersionStateException extends \DomainException
{
}
