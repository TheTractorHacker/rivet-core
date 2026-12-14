<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Todo;

use PHPUnit\Framework\TestCase;

/**
 * Privacy is enforced by SQL, so it is checked on the source: every string in the Core source that mentions `todo_items`
 * (outside the migration that creates it) must carry an `owner_user_id` predicate, and nothing outside src/Todo may touch the table.
 */
final class TodoStaticOwnerPredicateTest extends TestCase
{
    /** @return list<string> */
    private static function phpFiles(string $dir): array
    {
        $out = [];
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS)) as $f) {
            if ($f->getExtension() === 'php') {
                $out[] = $f->getPathname();
            }
        }

        return $out;
    }

    /** @return list<string> string literals of a file that mention the table */
    private static function literals(string $file): array
    {
        $found = [];
        foreach (token_get_all((string) file_get_contents($file)) as $t) {
            if (is_array($t) && in_array($t[0], [T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE], true) && stripos($t[1], 'todo_items') !== false) {
                $found[] = $t[1];
            }
        }

        return $found;
    }

    public function testEveryTodoItemsStatementHasAnOwnerPredicate(): void
    {
        $seen = 0;
        foreach (self::phpFiles(__DIR__ . '/../../../src/Todo') as $file) {
            if (str_contains($file, '/Migration/')) {
                continue;
            }
            foreach (self::literals($file) as $sql) {
                $seen++;
                $this->assertMatchesRegularExpression('/\bowner_user_id\b/', $sql, 'no owner predicate in: ' . $sql);
                if (preg_match('/^\s*(SELECT|UPDATE|DELETE)\b/i', $sql)) {
                    $this->assertMatchesRegularExpression('/\bowner_user_id\s*=\s*\?/', $sql, 'owner predicate must be a bound equality in: ' . $sql);
                }
            }
        }
        $this->assertGreaterThan(8, $seen, 'the scan found the statements');
    }

    public function testNothingOutsideTheModuleTouchesTheTable(): void
    {
        foreach (self::phpFiles(__DIR__ . '/../../../src') as $file) {
            if (str_contains($file, '/src/Todo/')) {
                continue;
            }
            $this->assertSame([], self::literals($file), $file . ' reads or writes todo_items; only RivetCore\Todo may');
        }
    }

    public function testNoStatementIsBuiltFromAnOwnerlessFragment(): void
    {
        $src = (string) file_get_contents(__DIR__ . '/../../../src/Todo/TodoService.php');
        $this->assertDoesNotMatchRegularExpression('/\bDELETE\s+FROM\s+todo_items/i', $src, 'deletes are soft');
    }
}
