<?php

declare(strict_types=1);

/**
 * Checks that the first numbered heading of CHANGELOG.md is the version of the tag about to be cut.
 *
 * Usage: php scripts/check-release-heading.php <tag> [path/to/CHANGELOG.md]
 *
 * The tag may carry a leading "v" (v1.0.0-rc.91). The first "## " heading that is not "[Unreleased]" must read
 * exactly "## 1.0.0-rc.91" or "## [1.0.0-rc.91]". Anything else (no heading, an older version first, a heading with
 * extra text) exits 1 with a message. The editions' update check compares that heading with composer.lock, so a
 * mismatch would lock every page after an update. release.yml runs this before a release is made; run it by hand
 * before tagging.
 */

if (PHP_SAPI !== 'cli') {
    exit(2);
}

/**
 * @return array{0: bool, 1: string} ok flag and a one-line message
 */
function checkReleaseHeading(string $tag, string $changelog): array
{
    $version = ltrim($tag, 'v');
    if ($version === '') {
        return [false, 'no tag given'];
    }
    $first = null;
    foreach (preg_split('/\R/', $changelog) ?: [] as $line) {
        if (!str_starts_with($line, '## ')) {
            continue;
        }
        if (preg_match('/^## \[?unreleased\]?\s*$/i', $line) === 1) {
            continue;
        }
        $first = rtrim($line);
        break;
    }
    if ($first === null) {
        return [false, "CHANGELOG.md has no numbered heading; add \"## $version\" above the older ones"];
    }
    if ($first === "## $version" || $first === "## [$version]") {
        return [true, "ok: the first numbered heading is \"$first\""];
    }
    return [false, "the first numbered heading of CHANGELOG.md is \"$first\", but the tag is $tag; it must read \"## $version\""];
}

if (realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    $tag = $argv[1] ?? '';
    $path = $argv[2] ?? dirname(__DIR__) . '/CHANGELOG.md';
    $text = is_readable($path) ? file_get_contents($path) : false;
    if ($tag === '' || $text === false) {
        fwrite(STDERR, "usage: php scripts/check-release-heading.php <tag> [CHANGELOG.md]\n");
        exit(2);
    }
    [$ok, $message] = checkReleaseHeading($tag, $text);
    fwrite($ok ? STDOUT : STDERR, $message . "\n");
    exit($ok ? 0 : 1);
}
