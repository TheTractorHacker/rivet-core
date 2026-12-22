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
        [$code, $err] = $this->runOnce(['--dir=/tmp', '--listen=0.0.0.0:8471']);
        self::assertSame(2, $code, 'never on a public address');
        self::assertStringContainsString('loopback', $err);
        self::assertSame(2, $this->runOnce(['--dir=/tmp', '--max-connections=0'])[0]);
        self::assertSame(1, $this->runOnce(['--dir=/nonexistent-' . bin2hex(random_bytes(4))])[0]);
    }

    public function testItRestartsAProcessThatDiedAndCleansUpWhenItStops(): void
    {
        $dir = sys_get_temp_dir() . '/rinst_' . bin2hex(random_bytes(4));
        mkdir($dir, 0700);
        $files = new InstantFiles($dir);
        $probe = stream_socket_server('tcp://127.0.0.1:0');
        self::assertIsResource($probe);
        $addr = (string) stream_socket_get_name($probe, false);
        fclose($probe);
        $p = proc_open([PHP_BINARY, self::SCRIPT, "--dir=$dir", "--listen=$addr", '--max-connections=700'], [['pipe', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']], $pipes);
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
            self::assertTrue($until(static fn (): bool => count($pids()) === 2), 'two processes share the port');
            $first = $pids();
            $key = $files->key();
            posix_kill($first[0], SIGKILL);
            self::assertTrue($until(static fn (): bool => ($pids()[0] ?? $first[0]) !== $first[0]), 'a new process took its place');
            self::assertSame($first[1], $pids()[1], 'the other one was left alone');
            self::assertSame($key, $files->key(), 'the tickets stay valid');
            proc_terminate($p);
            self::assertTrue($until(static fn (): bool => !proc_get_status($p)['running']));
            if (function_exists('pcntl_async_signals')) {
                self::assertSame(['key'], array_values(array_diff(scandir($dir) ?: [], ['.', '..'])));
            }
            self::assertTrue($until(static fn (): bool => !posix_kill($first[1], 0)), 'no process is left behind');
        } finally {
            proc_close($p);
            array_map('unlink', glob($dir . '/*') ?: []);
            rmdir($dir);
        }
    }
}
