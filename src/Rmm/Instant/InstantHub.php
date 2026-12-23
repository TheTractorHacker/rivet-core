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
     * Run until SIGTERM or SIGINT. With the `pcntl` extension (part of every Ubuntu and Debian PHP command line) each process is a fork that shares the listening socket;
     * without it (the plain Docker image of PHP) there is one process, for at most {@see InstantProtocol::PER_PROCESS_MAX} agents.
     *
     * It returns in the parent AND in every fork (when that one ends): the caller compares its process id and lets a fork only exit.
     *
     * @throws \RuntimeException when a socket cannot be opened
     */
    public static function run(InstantFiles $files, int $maxConnections, int $signalsPerSecond, \Closure $log): int
    {
        [$shards, $each] = self::plan($maxConnections);
        $listen = InstantShard::listen($files);
        if (!function_exists('pcntl_fork')) {
            if ($shards > 1) {
                $log('the pcntl extension is missing: one process, at most ' . InstantProtocol::PER_PROCESS_MAX . ' agents');
            }
            $s = new InstantShard($files, $listen, 0, min($maxConnections, InstantProtocol::PER_PROCESS_MAX), (float) $signalsPerSecond);
            $s->open();
            $s->run();

            return 0;
        }
        // The end of this pair tells the children that the parent is gone, however it ended.
        $pair = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
        if ($pair === false) {
            throw new \RuntimeException('cannot open a socket pair');
        }
        [$alive, $watch] = $pair;
        $stop = false;
        pcntl_async_signals(true);
        $on = static function () use (&$stop): void {
            $stop = true;
        };
        pcntl_signal(SIGTERM, $on);
        pcntl_signal(SIGINT, $on);
        /** @var array<int,array{0:int,1:int}> $children process id => [shard, started] */
        $children = [];
        $again = array_fill(0, $shards, 0);
        $failures = 0;
        while (!$stop) {
            foreach ($again as $i => $at) {
                if ($at < 0 || $at > time()) {
                    continue;
                }
                $pid = pcntl_fork();
                if ($pid === 0) {
                    fclose($alive);
                    pcntl_signal(SIGTERM, SIG_DFL);
                    pcntl_signal(SIGINT, SIG_IGN);

                    return self::child($files, $listen, $i, $each, max(1.0, $signalsPerSecond / $shards), $watch, $log);
                }
                if ($pid < 0) {
                    $again[$i] = time() + 5;
                    continue;
                }
                $children[$pid] = [$i, time()];
                $again[$i] = -1;
            }
            usleep(250000);
            while (($pid = pcntl_waitpid(-1, $status, WNOHANG)) > 0) {
                if (!isset($children[$pid])) {
                    continue;
                }
                [$i, $started] = $children[$pid];
                unset($children[$pid]);
                $again[$i] = time() + 2;
                $failures = time() - $started < 5 ? $failures + 1 : 0;
                $log("process $i ended, starting it again");
                if ($failures >= 5 * $shards) {
                    $log('the processes keep ending right after their start; giving up');
                    $stop = true;
                }
            }
        }
        fclose($alive);
        for ($until = microtime(true) + 5; $children !== [] && microtime(true) < $until;) {
            $pid = pcntl_waitpid(-1, $status, WNOHANG);
            if ($pid > 0) {
                unset($children[$pid]);
            } else {
                usleep(20000);
            }
        }

        return $failures >= 5 * $shards ? 1 : 0;
    }

    /**
     * @param resource $listen
     * @param resource $watch
     */
    private static function child(InstantFiles $files, $listen, int $shard, int $each, float $perSecond, $watch, \Closure $log): int
    {
        try {
            $s = new InstantShard($files, $listen, $shard, $each, $perSecond, $watch);
            $s->open();
            $s->run();

            return 0;
        } catch (\Throwable $e) {
            $log("process $shard: " . $e->getMessage());

            return 1;
        }
    }
}
