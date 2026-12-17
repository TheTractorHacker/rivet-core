<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

/**
 * The syntax of a profile body. `native` is whatever the provider's own file format is (for example a ClamAV `clamd.conf`).
 *
 * @api
 */
enum ConfigFormat: string
{
    case Xml = 'xml';
    case Yaml = 'yaml';
    case Json = 'json';
    case Native = 'native';
}
