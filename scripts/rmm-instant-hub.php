<?php

declare(strict_types=1);

/*
 * The instant job delivery service (docs/rmm/INSTANT_JOBS.md): keeps the agents' waiting requests and tells an agent "check for jobs now". One small always-on process
 * group; needs only the PHP command line (`pcntl` for more than 900 agents), no database, no Redis and no configuration file of the application.
 *
 *   php vendor/rivet/rivet-core/scripts/rmm-instant-hub.php --dir=/run/rivetit-instant [--max-connections=N] [--signals-per-second=20]
 *
 *   --dir                 the directory shared with the web application and the web server (same user, or a group all are in); must exist and be closed to others.
 *                         The web server forwards /api/v1/agent_instant to the socket agents.sock in it. No network port is opened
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

$log = static function (string $m): void {
    fwrite(STDERR, "rmm-instant: $m\n");
};
$o = getopt('', ['dir:', 'max-connections:', 'signals-per-second:'], $rest);
$dir = is_string($o['dir'] ?? null) ? rtrim($o['dir'], '/') : '';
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
if ($dir === '' || $dir[0] !== '/' || $rest < $argc) {
    $log('usage: rmm-instant-hub.php --dir=/run/rivetit-instant [--max-connections=N] [--signals-per-second=20]');
    exit(2);
}
if (!is_dir($dir) || !is_writable($dir)) {
    $log("$dir does not exist or cannot be written by this user");
    exit(1);
}
clearstatcache();
if ((fileperms($dir) & 0007) !== 0) {
    $log("$dir is open to every user of this server; its mode must be 0750 or stricter");
    exit(1);
}
$files = new InstantFiles($dir);
$lock = @fopen($dir . '/lock', 'c');
if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
    $log("another instance already uses $dir");
    exit(1);
}
$files->clean();
$files->ensureKey();
$log("starting: at most $max agents, $rate signals per second, directory $dir");
$parent = getmypid();
try {
    $code = InstantHub::run($files, $max, $rate, $log);
} catch (\RuntimeException $e) {
    $log($e->getMessage());
    $code = 1;
}
if (getmypid() !== $parent) {
    exit($code);   // one of the forks: the files belong to the parent
}
$files->clean();
$log('stopped');
exit($code);
