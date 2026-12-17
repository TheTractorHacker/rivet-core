<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

use RivetCore\Security\SecurityProvider;

/**
 * Validation of a profile body before it can be published: size, syntax of the format, no secret field in the body (secrets live only in the sealed
 * integration store), then the provider's own {@see SecurityProvider::validate()}.
 *
 * For `json` the provider gets the decoded object. For `xml`, `yaml` and `native` Core has no parser it can trust for every dialect, so the provider gets
 * `['format' => ..., 'body' => ...]` and must parse its own file; Core only checks that XML is well formed with no DOCTYPE (no entity tricks).
 *
 * @api
 */
final class ConfigValidator
{
    public const MAX_BYTES = 1048576;

    /** @return list<string> the problems; empty when the body is acceptable */
    public static function validate(SecurityProvider $provider, ConfigFormat $format, string $body): array
    {
        if ($body === '' || trim($body) === '') {
            return ['The body is empty.'];
        }
        if (strlen($body) > self::MAX_BYTES) {
            return ['The body is larger than ' . self::MAX_BYTES . ' bytes.'];
        }
        if (str_contains($body, "\0") || !mb_check_encoding($body, 'UTF-8')) {
            return ['The body must be UTF-8 text without NUL bytes.'];
        }
        $config = ['format' => $format->value, 'body' => $body];
        if ($format === ConfigFormat::Json) {
            $decoded = json_decode($body, true, 32);
            if (!is_array($decoded) || ($decoded !== [] && array_is_list($decoded))) {
                return ['The body is not a JSON object.'];
            }
            $problems = [];
            foreach ($provider->configSchema() as $field => $def) {
                if (!empty($def['secret']) && array_key_exists($field, $decoded)) {
                    $problems[] = 'Field ' . $field . ' is a secret: keep it in the integration, not in a profile.';
                }
            }
            if ($problems !== []) {
                return $problems;
            }
            $config = $decoded;
        } elseif ($format === ConfigFormat::Xml) {
            if (preg_match('/<!DOCTYPE|<!ENTITY/i', $body) === 1) {
                return ['XML with a DOCTYPE or an ENTITY is refused.'];
            }
            $prev = libxml_use_internal_errors(true);
            $doc = new \DOMDocument();
            $ok = $doc->loadXML($body, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
            libxml_clear_errors();
            libxml_use_internal_errors($prev);
            if (!$ok) {
                return ['The body is not well-formed XML.'];
            }
        }

        return array_map(static fn ($p): string => (string) $p, $provider->validate($config));
    }

    /** A name for a profile or a layer reference never needs more than this. */
    public static function cleanName(string $name): string
    {
        $name = trim($name);
        if ($name === '' || mb_strlen($name) > 120 || preg_match('/[\x00-\x1f]/', $name) === 1) {
            throw new \InvalidArgumentException('A name is 1 to 120 characters without control characters.');
        }

        return $name;
    }
}
