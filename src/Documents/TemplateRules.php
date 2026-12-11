<?php

declare(strict_types=1);

namespace RivetCore\Documents;

/**
 * Input rules every {@see DocumentTemplateStoreInterface} implementation applies the same way.
 *
 * @internal
 */
final class TemplateRules
{
    public const MAX_META_BYTES = 60000;
    public const MAX_NOTE = 255;
    public const MAX_TITLE = 200;
    public const MAX_DOC_TYPE = 40;

    public static function key(string $key): string
    {
        if (preg_match(DocumentTemplateStoreInterface::KEY_RE, $key) !== 1) {
            throw new \InvalidArgumentException('A template key is 1 to 100 lowercase letters, digits, dots, dashes or underscores, starting with a letter or digit.');
        }

        return $key;
    }

    public static function title(string $title): string
    {
        $title = trim($title);
        if ($title === '' || mb_strlen($title) > self::MAX_TITLE) {
            throw new \InvalidArgumentException('A template title is 1 to ' . self::MAX_TITLE . ' characters.');
        }

        return $title;
    }

    public static function docType(string $docType): string
    {
        if (preg_match('/^[a-z][a-z0-9_-]{0,39}$/D', $docType) !== 1) {
            throw new \InvalidArgumentException('A document type is 1 to ' . self::MAX_DOC_TYPE . ' lowercase letters, digits, dashes or underscores.');
        }

        return $docType;
    }

    public static function source(string $source): string
    {
        if ($source !== DocumentTemplateStoreInterface::SOURCE_CUSTOM && $source !== DocumentTemplateStoreInterface::SOURCE_BUILTIN) {
            throw new \InvalidArgumentException('Unknown version source "' . $source . '".');
        }

        return $source;
    }

    /** The body must parse as merge source (syntax only; partials are resolved when a document is made). */
    public static function body(string $body): void
    {
        if (trim($body) === '') {
            throw new \InvalidArgumentException('The template body is empty.');
        }
        try {
            Merge::paths($body);
        } catch (MergeException $e) {
            throw new \InvalidArgumentException($e->getMessage(), 0, $e);
        }
    }

    /**
     * @param array<string,mixed> $meta
     * @return string canonical meta_json
     */
    public static function meta(array $meta): string
    {
        $json = DocumentContentHash::canonicalMeta($meta);
        if (strlen($json) > self::MAX_META_BYTES) {
            throw new \InvalidArgumentException('The template metadata is larger than ' . self::MAX_META_BYTES . ' bytes.');
        }

        return $json;
    }

    public static function note(?string $note): ?string
    {
        return $note === null || $note === '' ? null : mb_substr($note, 0, self::MAX_NOTE);
    }
}
