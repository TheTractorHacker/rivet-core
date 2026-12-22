<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Instant;

/**
 * The parent of the instant delivery service: starts the {@see InstantShard} processes, restarts one that ended, and stops them all. It holds no connection itself.
 *
 * @internal
 */
final class InstantHub
{
    /** Agents one process is planned for; the rest up to {@see InstantProtocol::PER_PROCESS_MAX} is room for an uneven spread. */
    private const PLAN = 600;

    /**
     * The default connection limit: every waiting agent takes two connections of the web server, and a stock nginx has 768 per processor (`worker_connections`), so 190 agents
     * use half of them and the web pages keep the other half. A server whose nginx was raised sets --max-connections.
     */
    public static function defaultMaxConnections(): int
    {
        $n = substr_count((string) @file_get_contents('/proc/cpuinfo'), "\nprocessor") + 1;

        return 190 * max(1, min(64, $n));
    }

    /** @return array{0:int,1:int} processes, connections each */
    public static function plan(int $maxConnections): array
    {
        $shards = max(1, min(64, (int) ceil($maxConnections / self::PLAN)));

        return [$shards, $shards === 1 ? $maxConnections : min(InstantProtocol::PER_PROCESS_MAX, (int) ceil($maxConnections / $shards * 1.25))];
    }

    /**
     * Run until SIGTERM (or until killed: the children see their pipe end and stop by themselves).
     *
     * @param list<string> $childCommand the command of one process, without --shard
     */
    public static function supervise(array $childCommand, int $shards, \Closure $log): int
    {
        $stop = false;
        if (function_exists('pcntl_async_signals')) {
            pcntl_async_signals(true);
            $on = static function () use (&$stop): void {
                $stop = true;
            };
            pcntl_signal(SIGTERM, $on);
            pcntl_signal(SIGINT, $on);
        }
        /** @var array<int,array{proc:resource,pipe:resource,at:int}> $children */
        $children = [];
        $again = array_fill(0, $shards, 0);
        $failures = 0;
        while (!$stop) {
            foreach ($again as $i => $at) {
                if (!isset($children[$i]) && $at <= time()) {
                    $pipes = [];
                    $proc = proc_open([...$childCommand, '--shard=' . $i], [0 => ['pipe', 'r'], 1 => STDERR, 2 => STDERR], $pipes);
                    if ($proc === false) {
                        $again[$i] = time() + 5;
                        continue;
                    }
                    $children[$i] = ['proc' => $proc, 'pipe' => $pipes[0], 'at' => time()];
                }
            }
            usleep(250000);
            foreach ($children as $i => $c) {
                $st = proc_get_status($c['proc']);
                if ($st['running']) {
                    continue;
                }
                fclose($c['pipe']);
                proc_close($c['proc']);
                unset($children[$i]);
                $again[$i] = time() + 2;
                $quick = time() - $c['at'] < 5;
                $failures = $quick ? $failures + 1 : 0;
                $log("process $i ended (exit {$st['exitcode']}), starting it again");
                if ($failures >= 5 * $shards) {
                    $log('the processes keep ending right after their start; giving up');
                    $stop = true;
                }
            }
        }
        foreach ($children as $c) {
            fclose($c['pipe']);
        }
        $until = microtime(true) + 5;
        foreach ($children as $c) {
            while (proc_get_status($c['proc'])['running'] && microtime(true) < $until) {
                usleep(50000);
            }
            proc_terminate($c['proc'], 9);
        }

        return $failures >= 5 * $shards ? 1 : 0;
    }
}
