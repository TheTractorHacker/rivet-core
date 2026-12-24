<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Instant;

/**
 * One process of the instant delivery service: holds the agents' waiting requests and answers one the moment the web application says "device N has a job".
 *
 * It has no database, no Redis and no access to jobs. The only things it can tell an agent are "check for jobs now" and "nothing yet". One stream_select() loop, no
 * threads and no extension; everything it keeps is bounded (connections, request heads, remembered signals, rate buckets).
 *
 * The web server connects through a Unix socket in the shared directory, never through a port: only the users of that directory can listen there or connect. Several
 * processes accept from the one socket the parent opened, because stream_select() stops at 1024 descriptors; a full process leaves new connections to the others. Each has
 * its own message socket and the web application writes to all of them, so a signal reaches the process that holds the device.
 *
 * @internal
 */
final class InstantShard
{
    /** @var resource|null */
    private $listen = null;
    /** @var resource|null */
    private $signals = null;
    private string $key = '';

    /** @var array<int,array{sock:resource,buf:string,until:float,dev:int}> connection id => state; dev 0 = the request head is not complete yet */
    private array $conns = [];
    /** @var array<int,list<int>> device => its held connections, oldest first */
    private array $byDevice = [];
    /** @var array<int,int> device => when it was last signalled (wall clock, milliseconds, stamped by the sender) */
    private array $memory = [];
    /** @var array<int,int> device => tickets issued up to this moment (milliseconds) are refused */
    private array $denied = [];
    /** @var array<int,array{0:float,1:float}> device => [tokens, when] */
    private array $buckets = [];
    /** @var array<int,true> devices whose signal waits for the send rate, in order */
    private array $queue = [];

    /** Connections of agents that showed a valid ticket; only these count against the limit. */
    private int $held = 0;
    /** @var array<int,true> connections that did not send a complete request head yet, oldest first */
    private array $pending = [];
    private float $nextFullAccept = 0.0;
    private float $tokens;
    private float $tokensAt;
    private float $nextSweep = 0.0;
    private float $nextStatus = 0.0;
    private bool $stopping = false;
    /** @var array{accepted:int,refused_full:int,refused_ticket:int,refused_rate:int,signals:int,delivered:int} */
    private array $count = ['accepted' => 0, 'refused_full' => 0, 'refused_ticket' => 0, 'refused_rate' => 0, 'signals' => 0, 'delivered' => 0];
    private int $lastFullAt = 0;
    private int $lastConnectAt = 0;
    private readonly int $startedAt;

    /**
     * @param resource $listen the listening socket ({@see listen()}); shared with the other processes
     * @param float $perSecond signals this process sends per second once its burst (the same number, at least 5) is used: a run on the whole fleet must not bring every agent at once
     * @param resource|null $parent the read end of a pipe the parent holds; its end means "stop"
     */
    public function __construct(
        private readonly InstantFiles $files,
        $listen,
        private readonly int $shard,
        private readonly int $maxConnections,
        private readonly float $perSecond,
        private $parent = null,
    ) {
        $this->listen = $listen;
        $this->startedAt = time();
        $this->tokens = $this->burst();
        $this->tokensAt = self::clock();
    }

    private static function clock(): float
    {
        return hrtime(true) / 1e9;
    }

    private function burst(): float
    {
        return max(5.0, $this->perSecond);
    }

    /**
     * Open the socket the web server connects to. Its directory decides who may: the file itself is open to the owner and the group only.
     *
     * @return resource
     * @throws \RuntimeException with the reason
     */
    public static function listen(InstantFiles $files)
    {
        $path = $files->agents();
        @unlink($path);
        $old = umask(0007);
        $listen = @stream_socket_server('unix://' . $path, $no, $why, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, stream_context_create(['socket' => ['backlog' => 1024]]));
        umask($old);
        if ($listen === false) {
            throw new \RuntimeException("cannot open $path: $why");
        }
        stream_set_blocking($listen, false);

        return $listen;
    }

    /** Open the message socket. @throws \RuntimeException with the reason */
    public function open(): void
    {
        $this->key = $this->files->ensureKey();
        if ($this->files->key() === '') {
            throw new \RuntimeException('cannot write the ticket key in ' . $this->files->dir);
        }
        $path = $this->files->socket($this->shard);
        @unlink($path);
        $old = umask(0007);
        $signals = @stream_socket_server('udg://' . $path, $no, $why, STREAM_SERVER_BIND);
        umask($old);
        if ($signals === false) {
            throw new \RuntimeException("cannot open $path: $why");
        }
        stream_set_blocking($signals, false);
        $this->signals = $signals;
        $this->writeStatus();
    }

    public function run(): void
    {
        while (!$this->stopping) {
            $this->tick(1.0);
        }
        $this->shutdown();
    }

    public function stop(): void
    {
        $this->stopping = true;
    }

    /** One pass of the loop: wait up to `$wait` seconds for something to do, then do it. */
    public function tick(float $wait): void
    {
        if ($this->listen === null || $this->signals === null) {
            throw new \LogicException('open() first');
        }
        if ($this->queue !== []) {
            $wait = min($wait, 0.02);
        }
        $read = ['signals' => $this->signals];
        if ($this->held < $this->maxConnections) {
            $read['listen'] = $this->listen;
        } else {
            // Full: another process with room takes a new connection at once. What still waits after a moment is accepted here, to be told that there is no place.
            $wait = min($wait, 0.25);
        }
        if ($this->parent !== null) {
            $read['parent'] = $this->parent;
        }
        foreach ($this->conns as $id => $c) {
            $read[$id] = $c['sock'];
        }
        $w = $e = null;
        $n = @stream_select($read, $w, $e, (int) $wait, (int) (($wait - (int) $wait) * 1e6));
        if ($n === false) {
            usleep(10000);   // interrupted by a signal
            $read = [];
        }
        foreach ($read as $id => $sock) {
            if ($id === 'signals') {
                $this->readSignals();
            } elseif ($id === 'parent') {
                if (fread($sock, 64) === '' && feof($sock)) {
                    $this->stopping = true;
                }
            } elseif ($id === 'listen') {
                $this->accept();
            } elseif (isset($this->conns[$id])) {
                $this->readConnection($id);
            }
        }
        $now = self::clock();
        if ($this->held >= $this->maxConnections && $now >= $this->nextFullAccept) {
            $this->nextFullAccept = $now + 0.25;
            $this->accept();
        }
        $this->sendQueued();
        if ($now >= $this->nextSweep) {
            $this->nextSweep = $now + 1.0;
            $this->readKey();
            $this->sweep($now);
        }
        if ($now >= $this->nextStatus) {
            $this->writeStatus();
        }
    }

    // ------------------------------------------------------------------ the web application's messages

    private function readSignals(): void
    {
        for ($i = 0; $i < 200 && $this->signals !== null; ++$i) {
            $raw = @stream_socket_recvfrom($this->signals, InstantProtocol::MESSAGE_MAX_BYTES);
            if ($raw === false || $raw === '') {
                return;
            }
            $d = json_decode($raw, true);
            if (!is_array($d) || !is_int($d['at'] ?? null)) {
                continue;
            }
            foreach (['jobs', 'drop'] as $kind) {
                foreach (is_array($d[$kind] ?? null) ? $d[$kind] : [] as $dev) {
                    if (!is_int($dev) || $dev < 1) {
                        continue;
                    }
                    if ($kind === 'drop') {
                        $this->denied[$dev] = max($d['at'], $this->denied[$dev] ?? 0);
                    }
                    // A revoked device is signalled too: its next request to the job path is what tells the agent that its credential ended.
                    ++$this->count['signals'];
                    $before = $this->memory[$dev] ?? 0;
                    $this->memory[$dev] = self::ahead($before) ? $d['at'] : max($d['at'], $before);
                    if (isset($this->byDevice[$dev])) {
                        $this->queue[$dev] = true;
                    }
                }
            }
        }
    }

    private function sendQueued(): void
    {
        if ($this->queue === []) {
            return;
        }
        $now = self::clock();
        $this->tokens = min($this->burst(), $this->tokens + ($now - $this->tokensAt) * $this->perSecond);
        $this->tokensAt = $now;
        foreach (array_keys($this->queue) as $dev) {
            if ($this->tokens < 1.0) {
                return;
            }
            unset($this->queue[$dev]);
            if (!isset($this->byDevice[$dev])) {
                continue;   // gone meanwhile: the remembered signal answers its next request
            }
            $this->tokens -= 1.0;
            foreach ($this->byDevice[$dev] as $id) {
                $this->signal($id, $dev);
            }
        }
    }

    private function signal(int $id, int $dev): void
    {
        ++$this->count['delivered'];
        $this->answer($id, 200, ['check_jobs' => true, 'at' => $this->memory[$dev] ?? 0]);
    }

    // ------------------------------------------------------------------ the agents' requests

    private function accept(): void
    {
        for ($i = 0; $i < 20 && $this->listen !== null; ++$i) {   // a few per pass, so that several processes share them evenly
            $sock = @stream_socket_accept($this->listen, 0);
            if ($sock === false) {
                return;
            }
            stream_set_blocking($sock, false);
            $id = (int) $sock;
            $this->conns[$id] = ['sock' => $sock, 'buf' => '', 'until' => self::clock() + InstantProtocol::HEAD_TIMEOUT_S, 'dev' => 0];
            $this->pending[$id] = true;
            $this->readConnection($id);   // the web server sends the head together with the connection
            if (count($this->pending) > InstantProtocol::PENDING_MAX) {
                $this->close((int) array_key_first($this->pending));   // silent connections only push each other out, never an agent
            }
        }
    }

    private function readConnection(int $id): void
    {
        $c = $this->conns[$id];
        $data = @fread($c['sock'], InstantProtocol::HEAD_MAX_BYTES);
        if ($data === false || $data === '') {
            if (feof($c['sock'])) {
                $this->close($id);   // the agent (or the web server for it) went away
            }

            return;
        }
        if ($c['dev'] !== 0) {
            return;   // nothing is expected while a request is held; it is ignored, never kept
        }
        $buf = $c['buf'] . $data;
        if (strlen($buf) > InstantProtocol::HEAD_MAX_BYTES) {
            $this->answer($id, 431, ['error' => 'Request head too large.', 'code' => 'invalid']);

            return;
        }
        $end = strpos($buf, "\r\n\r\n");
        if ($end === false) {
            $this->conns[$id]['buf'] = $buf;

            return;
        }
        $this->conns[$id]['buf'] = '';
        $this->request($id, substr($buf, 0, $end));
    }

    private function request(int $id, string $head): void
    {
        $lines = explode("\r\n", $head);
        if (preg_match('#^([A-Z]{1,10}) (/[^\s?]{0,200})(?:\?(\S{0,200}))? HTTP/1\.[01]$#D', $lines[0], $m) !== 1) {
            $this->answer($id, 400, ['error' => 'Bad request.', 'code' => 'invalid']);

            return;
        }
        if (!str_ends_with($m[2], '/' . InstantProtocol::ENDPOINT)) {
            $this->answer($id, 404, ['error' => 'Not found.', 'code' => 'not_found']);

            return;
        }
        if ($m[1] !== 'GET') {
            $this->answer($id, 405, ['error' => 'Use GET.', 'code' => 'method_not_allowed']);

            return;
        }
        $ticket = '';
        foreach ($lines as $l) {
            if (preg_match('/^authorization:\s*Bearer\s+(\S+)\s*$/iD', $l, $a) === 1) {
                $ticket = $a[1];
            }
        }
        $who = InstantTicket::verify($this->key, $ticket, time());
        if ($who === null || $who['iat'] * 1000 <= ($this->denied[$who['device']] ?? -1)) {
            $this->refuseTicket($id);

            return;
        }
        $dev = $who['device'];
        if (!$this->allow($dev)) {
            ++$this->count['refused_rate'];
            $this->answer($id, 429, ['error' => 'Too many requests.', 'code' => 'rate_limited'], 60);

            return;
        }
        if ($this->held >= $this->maxConnections) {
            ++$this->count['refused_full'];
            $this->lastFullAt = time();
            $this->answer($id, 503, ['error' => 'No free place; the check-ins deliver the jobs.', 'code' => 'full'], random_int(60, 300));

            return;
        }
        parse_str($m[3] ?? '', $q);
        $after = is_string($q['after'] ?? null) && preg_match('/^[0-9]{1,15}$/D', $q['after']) === 1 ? (int) $q['after'] : 0;
        if (self::ahead($after)) {
            $after = 0;   // a wrong value, or the clock was set back: it must not hide the next signal
        }
        $hold = is_string($q['hold'] ?? null) && preg_match('/^[0-9]{1,3}$/D', $q['hold']) === 1 ? (int) $q['hold'] : InstantProtocol::HOLD_DEFAULT_S;
        $hold = max(InstantProtocol::HOLD_MIN_S, min(InstantProtocol::HOLD_MAX_S, $hold));
        ++$this->count['accepted'];
        $this->lastConnectAt = time();
        unset($this->pending[$id]);
        ++$this->held;
        $this->conns[$id]['dev'] = $dev;
        $this->byDevice[$dev][] = $id;
        if (($this->memory[$dev] ?? 0) > $after) {
            // It came while the agent was between two requests. It goes through the queue like any other (this pass of the loop still sends it when there is room), or the
            // agents whose wait ends during a run on the whole fleet would all go past the send rate.
            $this->queue[$dev] = true;
        }
        // up to 10 % shorter at random, so agents that connected together drift apart
        $this->conns[$id]['until'] = self::clock() + $hold * (1 - random_int(0, 100) / 1000);
        if (count($this->byDevice[$dev]) > InstantProtocol::DEVICE_HELD_MAX) {
            $this->answer($this->byDevice[$dev][0], 200, ['check_jobs' => false]);
        }
    }

    private function refuseTicket(int $id): void
    {
        ++$this->count['refused_ticket'];
        $this->answer($id, 401, ['error' => 'The ticket is not valid; the next check-in brings a new one.', 'code' => 'ticket_invalid']);
    }

    private function allow(int $dev): bool
    {
        $now = self::clock();
        [$t, $at] = $this->buckets[$dev] ?? [(float) InstantProtocol::DEVICE_BURST, $now];
        $t = min((float) InstantProtocol::DEVICE_BURST, $t + ($now - $at) / InstantProtocol::DEVICE_REFILL_S);
        $ok = $t >= 1.0;
        $this->buckets[$dev] = [$ok ? $t - 1.0 : $t, $now];

        return $ok;
    }

    /** Stamps come from this host's clock, so one in the future means that the clock was set back (or that the value is wrong). */
    private static function ahead(int $at): bool
    {
        return $at > microtime(true) * 1000 + 1000;
    }

    /** @param array<string,mixed> $body */
    private function answer(int $id, int $status, array $body, int $retryAfter = 0): void
    {
        $json = (string) json_encode($body);
        // At most a few hundred bytes into an empty socket buffer: the write never has to wait.
        @fwrite($this->conns[$id]['sock'], "HTTP/1.1 $status " . ($status === 200 ? 'OK' : 'Refused') . "\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
            . ($retryAfter > 0 ? "Retry-After: $retryAfter\r\n" : '') . 'Content-Length: ' . strlen($json) . "\r\nConnection: close\r\n\r\n" . $json);
        @stream_socket_shutdown($this->conns[$id]['sock'], STREAM_SHUT_WR);
        $this->close($id);
    }

    private function close(int $id): void
    {
        $dev = $this->conns[$id]['dev'];
        @fclose($this->conns[$id]['sock']);
        unset($this->conns[$id], $this->pending[$id]);
        if ($dev !== 0) {
            --$this->held;
            $left = array_values(array_filter($this->byDevice[$dev] ?? [], static fn (int $x): bool => $x !== $id));
            if ($left === []) {
                unset($this->byDevice[$dev]);
            } else {
                $this->byDevice[$dev] = $left;
            }
        }
    }

    // ------------------------------------------------------------------ upkeep

    /**
     * The web application replaces the key when instant delivery is switched off ({@see InstantFiles::rotateKey()}). Everybody who waits with a ticket of the old one is told
     * that it is not valid any more, and waits for the next check-in. A key that cannot be read changes nothing.
     */
    private function readKey(): void
    {
        $key = $this->files->key();
        if ($key === '' || $key === $this->key) {
            return;
        }
        $this->key = $key;
        $this->queue = [];
        foreach (array_keys(array_filter($this->conns, static fn (array $c): bool => $c['dev'] !== 0)) as $id) {
            $this->refuseTicket($id);
        }
    }

    private function sweep(float $now): void
    {
        foreach ($this->conns as $id => $c) {
            if ($c['until'] <= $now) {
                if ($c['dev'] === 0) {
                    $this->close($id);   // the request head never came
                } else {
                    $this->answer($id, 200, ['check_jobs' => false]);
                }
            }
        }
        $wall = (int) (microtime(true) * 1000);
        $this->memory = array_filter($this->memory, static fn (int $at): bool => $at > $wall - InstantProtocol::MEMORY_S * 1000);
        $this->denied = array_filter($this->denied, static fn (int $at): bool => $at > $wall - InstantProtocol::TICKET_MAX_S * 1000);
        $full = InstantProtocol::DEVICE_BURST * InstantProtocol::DEVICE_REFILL_S;
        $this->buckets = array_filter($this->buckets, static fn (array $b): bool => $b[1] > $now - $full);
    }

    private function writeStatus(): void
    {
        $this->nextStatus = self::clock() + InstantProtocol::STATUS_EVERY_S;
        $this->files->write($this->files->status($this->shard), (string) json_encode(['at' => time(), 'pid' => getmypid(), 'shard' => $this->shard, 'follows_key' => true, 'started_at' => $this->startedAt,
            'connected' => count($this->byDevice), 'limit' => $this->maxConnections, 'pending' => count($this->pending), 'last_connect_at' => $this->lastConnectAt, 'last_full_at' => $this->lastFullAt] + $this->count
            + ['memory_bytes' => memory_get_peak_usage(true), 'devices' => array_keys($this->byDevice)]));
    }

    private function shutdown(): void
    {
        foreach (array_keys($this->conns) as $id) {
            $this->answer($id, 200, ['check_jobs' => false, 'retry_s' => 20]);
        }
        foreach ([$this->listen, $this->signals] as $s) {
            if ($s !== null) {
                @fclose($s);
            }
        }
        $this->listen = $this->signals = null;
        @unlink($this->files->socket($this->shard));
        @unlink($this->files->status($this->shard));
    }
}
