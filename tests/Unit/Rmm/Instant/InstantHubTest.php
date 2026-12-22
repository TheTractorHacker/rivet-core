<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Rmm\Instant;

use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Instant\InstantFiles;

/** The service as it is started for real: the script, its processes, a process that dies, and the stop. */
final class InstantHubTest extends TestCase
{
    private const SCRIPT = __DIR__ . '/../../../../scripts/rmm-instant-hub.php';

    /**
     * @param list<string> $args
     * @return array{0:int,1:string}
     */
    private function runOnce(array $args): array
    {
        $p = proc_open([PHP_BINARY, self::SCRIPT, ...$args], [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes);
        self::assertIsResource($p);
        $err = (string) stream_get_contents($pipes[2]);

        return [proc_close($p), $err];
    }

    public function testWrongUseIsRefused(): void
    {
        self::assertSame(2, $this->runOnce([])[0]);
        self::assertSame(2, $this->runOnce(['--dir=/tmp', '--max-connections=0'])[0]);
        self::assertSame(1, $this->runOnce(['--dir=/nonexistent-' . bin2hex(random_bytes(4))])[0]);
        $open = sys_get_temp_dir() . '/rinst_' . bin2hex(random_bytes(4));
        mkdir($open);
        chmod($open, 0755);
        [$code, $err] = $this->runOnce(["--dir=$open"]);
        rmdir($open);
        self::assertSame(1, $code);
        self::assertStringContainsString('open to every user', $err);
    }

    #[\PHPUnit\Framework\Attributes\RequiresPhpExtension('pcntl')]
    public function testItRestartsAProcessThatDiedAndCleansUpWhenItStops(): void
    {
        $dir = sys_get_temp_dir() . '/rinst_' . bin2hex(random_bytes(4));
        mkdir($dir, 0700);
        $files = new InstantFiles($dir);
        $p = proc_open([PHP_BINARY, self::SCRIPT, "--dir=$dir", '--max-connections=700'], [['pipe', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']], $pipes);
        self::assertIsResource($p);
        try {
            $pids = static function () use ($files): array {
                $out = [];
                foreach ($files->statuses() as $s) {
                    $out[(int) $s['shard']] = (int) $s['pid'];
                }
                ksort($out);

                return $out;
            };
            $until = static function (\Closure $ok): bool {
                for ($end = microtime(true) + 20; microtime(true) < $end; usleep(50000)) {
                    if ($ok()) {
                        return true;
                    }
                }

                return false;
            };
            self::assertTrue($until(static fn (): bool => count($pids()) === 2), 'two processes share the socket');
            $first = $pids();
            self::assertSame(1, $this->runOnce(["--dir=$dir"])[0], 'a second instance refuses to start');
            self::assertSame(0, fileperms($files->agents()) & 0007, 'closed to other users');
            $key = $files->key();
            posix_kill($first[0], SIGKILL);
            self::assertTrue($until(static fn (): bool => ($pids()[0] ?? $first[0]) !== $first[0]), 'a new process took its place');
            self::assertSame($first[1], $pids()[1], 'the other one was left alone');
            self::assertSame($key, $files->key(), 'the tickets stay valid');
            proc_terminate($p);
            self::assertTrue($until(static fn (): bool => !proc_get_status($p)['running']));
            if (function_exists('pcntl_fork')) {
                self::assertSame(['key', 'lock'], array_values(array_diff(scandir($dir) ?: [], ['.', '..'])));
            }
            self::assertTrue($until(static fn (): bool => !posix_kill($first[1], 0)), 'no process is left behind');
        } finally {
            proc_close($p);
            array_map('unlink', glob($dir . '/*') ?: []);
            rmdir($dir);
        }
    }
}
