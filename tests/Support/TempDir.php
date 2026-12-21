<?php

declare(strict_types=1);

namespace RivetCore\Tests\Support;

/**
 * Throwaway directories for tests, and the ONE way to remove them. A test whose setUp was skipped still runs its tearDown with an empty path, and
 * `glob($dir . '/*')` then lists "/": every recursive or globbed cleanup goes through {@see remove()}, which refuses anything that is not the test's
 * own directory below the system temp directory.
 */
final class TempDir
{
    public static function make(): string
    {
        $d = sys_get_temp_dir() . '/rmm_t9_' . bin2hex(random_bytes(5));
        mkdir($d, 0750);

        return $d;
    }

    /**
     * Remove `$dir` and what is in it. Refused (false, nothing touched) unless it is a real directory (not a link) below the system temp directory,
     * in a directory there whose name starts with `$prefix`. Links inside are removed as links; their targets are never followed.
     */
    public static function remove(string $dir, string $prefix = 'rmm_t9_'): bool
    {
        if ($dir === '' || $prefix === '' || is_link(rtrim($dir, '/')) || !is_dir($dir)) {
            return false;
        }
        $real = realpath($dir);
        $tmp = realpath(sys_get_temp_dir());
        if ($real === false || $tmp === false || !str_starts_with($real, rtrim($tmp, '/') . '/')
            || !str_starts_with(substr($real, strlen(rtrim($tmp, '/')) + 1), $prefix)) {
            return false;
        }
        self::removeTree($real);

        return true;
    }

    private static function removeTree(string $dir): void
    {
        foreach (scandir($dir) ?: [] as $name) {
            if ($name === '.' || $name === '..') {
                continue;
            }
            $path = $dir . '/' . $name;
            is_dir($path) && !is_link($path) ? self::removeTree($path) : @unlink($path);
        }
        @rmdir($dir);
    }
}
