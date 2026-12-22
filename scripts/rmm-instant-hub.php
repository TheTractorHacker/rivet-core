<?php

declare(strict_types=1);

/*
 * The instant job delivery service (docs/rmm/INSTANT_JOBS.md): keeps the agents' waiting requests and tells an agent "check for jobs now". One small always-on process
 * group; needs only the PHP command line, no extension, no database, no Redis and no configuration file of the application.
 *
 *   php vendor/rivet/rivet-core/scripts/rmm-instant-hub.php --dir=/run/rivetit-instant [--listen=127.0.0.1:8471] [--max-connections=N] [--signals-per-second=20]
 *
 *   --dir                 the directory shared with the web application (same user, or a group both are in); must exist
 *   --listen              loopback address and port the web server forwards /api/v1/agent_instant to
 *   --max-connections     most agents connected at once (default: 190 per processor, what a stock nginx can carry next to the web pages; docs section "Large fleets")
 *   --signals-per-second  most agents told to fetch jobs in one second, after a first burst of the same number (default 20)
 *
 * Run it as the web server's user (never root) from systemd or supervisord. Exit codes: 0 stopped, 1 failed, 2 wrong usage.
 */

if (PHP_SAPI !== 'cli') {
    exit(2);
}
// No autoloader on purpose: a broken or half-finished update of the application must not stop this process from starting.
foreach (['InstantProtocol', 'InstantTicket', 'InstantFiles', 'InstantShard', 'InstantHub'] as $c) {
    require_once dirname(__DIR__) . "/src/Rmm/Instant/$c.php";
}

use RivetCore\Rmm\Instant\InstantFiles;
use RivetCore\Rmm\Instant\InstantHub;
use RivetCore\Rmm\Instant\InstantShard;

$log = static function (string $m): void {
    fwrite(STDERR, "rmm-instant: $m\n");
};
$o = getopt('', ['dir:', 'listen:', 'max-connections:', 'signals-per-second:', 'shard:'], $rest);
$dir = is_string($o['dir'] ?? null) ? rtrim($o['dir'], '/') : '';
$listen = is_string($o['listen'] ?? null) ? $o['listen'] : '127.0.0.1:8471';
$num = static function (string $k, int $default, int $lo, int $hi) use ($o, $log): int {
    $v = filter_var($o[$k] ?? $default, FILTER_VALIDATE_INT, ['options' => ['min_range' => $lo, 'max_range' => $hi]]);
    if ($v === false) {
        $log("--$k must be a whole number from $lo to $hi");
        exit(2);
    }

    return $v;
};
$max = $num('max-connections', InstantHub::defaultMaxConnections(), 1, 50000);
$rate = $num('signals-per-second', 20, 1, 10000);
$shard = $num('shard', -1, -1, 63);
if ($dir === '' || $dir[0] !== '/' || $rest < $argc) {
    $log('usage: rmm-instant-hub.php --dir=/run/rivetit-instant [--listen=127.0.0.1:8471] [--max-connections=N] [--signals-per-second=20]');
    exit(2);
}
if (preg_match('/^(127\.0\.0\.1|\[::1\]):[0-9]{1,5}$/D', $listen) !== 1) {
    $log('--listen must be a loopback address with a port (the web server in front of it does TLS)');
    exit(2);
}
if (!is_dir($dir) || !is_writable($dir)) {
    $log("$dir does not exist or cannot be written by this user");
    exit(1);
}
[$shards, $each] = InstantHub::plan($max);

if ($shard >= 0) {
    $s = new InstantShard(new InstantFiles($dir), $listen, $shard, $each, max(1.0, $rate / $shards), STDIN);
    try {
        $s->open();
    } catch (\RuntimeException $e) {
        $log("process $shard: " . $e->getMessage());
        exit(1);
    }
    $s->run();
    exit(0);
}

$files = new InstantFiles($dir);
$files->clean();
$files->ensureKey();
$log("starting: $listen, at most $max agents in $shards process(es), $rate signals per second, directory $dir");
$code = InstantHub::supervise([PHP_BINARY, '-d', 'memory_limit=256M', __FILE__, "--dir=$dir", "--listen=$listen", "--max-connections=$max", "--signals-per-second=$rate"], $shards, $log);
$files->clean();
$log('stopped');
exit($code);
