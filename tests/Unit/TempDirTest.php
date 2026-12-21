<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit;

use PHPUnit\Framework\TestCase;
use RivetCore\Tests\Support\TempDir;

final class TempDirTest extends TestCase
{
    public function testRefusesEverythingThatIsNotItsOwnDirectoryBelowTemp(): void
    {
        $own = TempDir::make();
        $outside = sys_get_temp_dir() . '/rc_outside_' . bin2hex(random_bytes(4));
        mkdir($outside);
        file_put_contents($outside . '/keep', 'x');
        $link = sys_get_temp_dir() . '/rmm_t9_link_' . bin2hex(random_bytes(4));
        symlink(dirname(__DIR__), $link);
        try {
            foreach (['', '/', sys_get_temp_dir(), sys_get_temp_dir() . '/', $own . '/..', $outside, $link, $link . '/', dirname(__DIR__), $own . '_missing'] as $bad) {
                self::assertFalse(TempDir::remove($bad), 'must refuse "' . $bad . '"');
            }
            self::assertFalse(TempDir::remove($own, ''), 'an empty prefix matches everything, so it is refused');
            self::assertFileExists($outside . '/keep');
            self::assertFileExists(__FILE__);
            self::assertDirectoryExists($own);
        } finally {
            @unlink($link);
            TempDir::remove($outside, 'rc_outside_');
            TempDir::remove($own);
        }
    }

    public function testRemovesItsTreeWithoutFollowingLinks(): void
    {
        $own = TempDir::make();
        $other = TempDir::make();
        file_put_contents($other . '/keep', 'x');
        mkdir($own . '/sub');
        file_put_contents($own . '/sub/.hidden', 'x');
        symlink($other, $own . '/to_dir');
        symlink($other . '/keep', $own . '/sub/to_file');

        self::assertTrue(TempDir::remove($own));
        self::assertDirectoryDoesNotExist($own);
        self::assertFileExists($other . '/keep');
        TempDir::remove($other);
    }
}
