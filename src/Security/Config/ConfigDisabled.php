<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

/**
 * Thrown when configuration management is used while its switch (`config_management`, which needs `security_config`) is off.
 *
 * @api
 */
final class ConfigDisabled extends \RuntimeException
{
    public function __construct()
    {
        parent::__construct('Configuration management is switched off.');
    }
}
