<?php

declare(strict_types=1);

namespace RivetCore\Documents;

/**
 * The SHA-256 fingerprint of what a template version says: its body and its metadata. It is stored when the version is created
 * and checked by {@see DocumentTemplateStoreInterface::verify()}, so a row edited behind the application's back is detectable. It
 * is also the value later phases freeze into a generated document or a sign-off record.
 *
 * The body is length-prefixed so a body can never be confused with a body plus metadata. Metadata is canonicalised (object keys
 * sorted, no insignificant whitespace), so the same content always hashes the same whatever order it was written in.
 *
 * @api
 */
final class DocumentContentHash
{
    /** @param array<string,mixed> $meta */
    public static function compute(string $body, array $meta = []): string
    {
        return hash('sha256', strlen($body) . ':' . $body . '|' . self::canonicalMeta($meta));
    }

    /**
     * The exact string stored in `meta_json`. An empty array is "{}".
     *
     * @param array<string,mixed> $meta
     * @throws \InvalidArgumentException when it cannot be encoded
     */
    public static function canonicalMeta(array $meta): string
    {
        if ($meta === []) {
            return '{}';
        }
        $json = json_encode(self::sorted($meta), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION);
        if ($json === false) {
            throw new \InvalidArgumentException('The template metadata cannot be stored as JSON.');
        }

        return $json;
    }

    private static function sorted(mixed $v): mixed
    {
        if (!is_array($v)) {
            return $v;
        }
        $out = array_map(self::sorted(...), $v);
        if (!array_is_list($out)) {
            ksort($out, SORT_STRING);
        }

        return $out;
    }
}
