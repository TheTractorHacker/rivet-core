<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Instant;

use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Store\Postgres\Guard\WriteBehind;
use RivetCore\Rmm\Support\Sql;

/**
 * The web application's side of instant job delivery (docs/rmm/INSTANT_JOBS.md): tells the always-on process that a device has a job, hands a connected agent its ticket at
 * the check-in, and says in plain words whether it works.
 *
 * Nothing here can fail or slow down a request: a message is one non-blocking local datagram, sent only after the job was committed, and every error means "the check-in will
 * deliver it", as without this feature. Off until the `instant_jobs` switch is on AND the edition passed the module option `instant_dir`.
 *
 * @api
 */
final class InstantDelivery
{
    public const STATE_OFF = 'off';
    public const STATE_NOT_SET_UP = 'not_set_up';
    public const STATE_NOT_RUNNING = 'not_running';
    public const STATE_WAITING = 'waiting';
    public const STATE_NOT_REACHABLE = 'not_reachable';
    public const STATE_FULL = 'full';
    public const STATE_WORKING = 'working';

    /** How long {@see dropMany()} waits for a slow service. */
    private const HAND_OVER_S = 2.0;

    private readonly ?InstantFiles $files;
    /**
     * The devices signalled inside the open transaction. Only the queued write owns it, so a rollback forgets it.
     *
     * @var \WeakReference<\ArrayObject<int,true>>|null
     */
    private ?\WeakReference $open = null;
    /** After a message could not be sent nothing is tried until then: a stopped or stuck process must not cost a bulk run anything. */
    private float $quietUntil = 0.0;

    /** @internal built by {@see \RivetCore\Rmm\RmmModule::instantDelivery()} */
    public function __construct(?string $dir, private readonly RmmSettings $settings, private readonly Sql $sql, private readonly WriteBehind $behind)
    {
        $this->files = $dir === null || $dir === '' ? null : new InstantFiles(rtrim($dir, '/'));
    }

    /** Both switches are on and the edition named the shared directory. */
    public function enabled(): bool
    {
        return $this->files !== null && $this->settings->featureOn(InstantProtocol::FEATURE) && $this->settings->featureOn('jobs');
    }

    /**
     * A job was queued for this device: tell its agent to check for jobs now. Inside a transaction of this module the message waits for the commit (and is dropped by a
     * rollback). An edition that queues jobs inside a transaction of its OWN calls this again after its commit. Never throws.
     */
    public function signal(int $deviceId): void
    {
        try {
            if ($deviceId < 1 || !$this->enabled()) {
                return;
            }
            if (!$this->behind->inTransaction()) {
                $this->send('jobs', [$deviceId]);

                return;
            }
            $batch = $this->open?->get();
            if ($batch === null) {
                $batch = new \ArrayObject();
                $this->open = \WeakReference::create($batch);
                $this->behind->defer(function () use ($batch): void {
                    $this->send('jobs', array_keys($batch->getArrayCopy()));
                });
            }
            $batch[$deviceId] = true;
        } catch (\Throwable $e) {
            error_log('rmm instant delivery: ' . get_class($e) . ': ' . $e->getMessage());
        }
    }

    /** The device's credential ended (revoked, retired, rotated): its open connection ends and its tickets are refused. Never throws. */
    public function drop(int $deviceId): void
    {
        try {
            if ($deviceId < 1 || $this->files === null) {
                return;
            }
            if ($this->behind->inTransaction()) {
                $this->behind->defer(fn () => $this->send('drop', [$deviceId]));   // the agent asks at once, and must then find itself revoked
            } else {
                $this->send('drop', [$deviceId]);
            }
        } catch (\Throwable) {
            // the ticket is useless for anything but "check for jobs", and expires by itself
        }
    }

    /**
     * {@see drop()} for many devices, in messages of up to 500 ids. Unlike drop() it waits for a slow service (at most about two seconds in all) and says whether every
     * message was handed to every process that runs. False: call it again, or let the tickets expire. When no process runs there is nothing to end and the answer is true.
     * Inside a transaction the messages wait for the commit, so the answer is false: call it after the commit to know. To switch the whole feature off use {@see dropAll()}.
     * Never throws.
     *
     * @param list<int> $deviceIds
     */
    public function dropMany(array $deviceIds): bool
    {
        try {
            $ids = array_values(array_unique(array_filter($deviceIds, static fn (int $id): bool => $id > 0)));
            if ($ids === [] || $this->files === null) {
                return true;
            }
            if ($this->behind->inTransaction()) {
                $this->behind->defer(function () use ($ids): void {
                    $this->handOver('drop', $ids);
                });

                return false;
            }

            return $this->handOver('drop', $ids);
        } catch (\Throwable $e) {
            error_log('rmm instant delivery: ' . get_class($e) . ': ' . $e->getMessage());

            return false;
        }
    }

    /**
     * End every connection and refuse every ticket handed out so far, whatever the number of devices: the ticket key is replaced, and the service notices it within about a
     * second. It holds after a restart of the service too. Core calls it when `instant_jobs`, `jobs` or the module is switched off through {@see RmmSettings}; an edition calls
     * it when it stops the feature in another way. Agents get a new ticket at their next check-in once it is on again.
     *
     * True: done, or there is nothing to end (no shared directory). False: not done; the key file cannot be written by this process, a service from before 1.0.0-rc.94 still
     * runs (restart it), or a transaction is open (it is done after the commit). Then {@see dropMany()}, or the tickets expire by themselves. Never throws.
     */
    public function dropAll(): bool
    {
        try {
            if ($this->files === null || !is_dir($this->files->dir)) {
                return true;
            }
            if ($this->behind->inTransaction()) {
                $this->behind->defer(function (): void {   // before the commit a check-in would still hand out a ticket of the new key
                    $this->replaceKey();
                });

                return false;
            }

            return $this->replaceKey();
        } catch (\Throwable $e) {
            error_log('rmm instant delivery: ' . get_class($e) . ': ' . $e->getMessage());

            return false;
        }
    }

    private function replaceKey(): bool
    {
        foreach ($this->fresh() as $s) {
            if (($s['follows_key'] ?? false) !== true) {
                error_log('rmm instant delivery: the tickets that are out stay valid until they expire: the running service is older than the application, restart it');

                return false;   // it read the key at its start only, and would refuse every new ticket until it is restarted
            }
        }
        if ($this->files === null || !$this->files->rotateKey()) {
            error_log('rmm instant delivery: the tickets that are out stay valid until they expire: the key file cannot be replaced by this user');

            return false;
        }

        return true;
    }

    /**
     * The `instant` block of a check-in response, null when nothing is offered: the switch is off, or the process has not been seen for ten minutes.
     *
     * @internal
     * @return array{ticket:string,hold_s:int}|null
     */
    public function offer(int $deviceId, int $intervalS): ?array
    {
        try {
            if (!$this->enabled() || $this->files === null || $this->lastSeen() < time() - InstantProtocol::OFFER_GRACE_S) {
                return null;
            }
            $key = $this->files->key();

            return $key === '' ? null : ['ticket' => InstantTicket::mint($key, $deviceId, time(), InstantTicket::ttl($intervalS)), 'hold_s' => InstantProtocol::HOLD_DEFAULT_S];
        } catch (\Throwable $e) {
            error_log('rmm instant delivery: ' . get_class($e) . ': ' . $e->getMessage());

            return null;   // never fails a check-in
        }
    }

    /** Is this device's agent connected right now, so that a job reaches it at once? (Refreshed every few seconds.) */
    public function connected(int $deviceId): bool
    {
        if (!$this->enabled()) {
            return false;
        }
        foreach ($this->fresh() as $s) {
            if (in_array($deviceId, is_array($s['devices'] ?? null) ? $s['devices'] : [], true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * For the settings or status page: `state` (one of the STATE_ constants), `summary` (one line), `detail` (what to do about it, '' when nothing), the connected agents, the
     * connection limit and the online agents that can use it.
     *
     * @return array{state:string,summary:string,detail:string,connected:int,limit:int,capable:int}
     */
    public function health(): array
    {
        $down = 'Instant delivery: not reachable, using check-ins';
        if (!$this->settings->featureOn(InstantProtocol::FEATURE) || !$this->settings->featureOn('jobs')) {
            return self::report(self::STATE_OFF, 'Instant delivery: off, using check-ins', '');
        }
        if ($this->files === null) {
            return self::report(self::STATE_NOT_SET_UP, $down, 'The shared directory of the instant delivery service is not configured on this server.');
        }
        $s = $this->fresh();
        $capable = $this->capable();
        if ($s === []) {
            return self::report(self::STATE_NOT_RUNNING, $down, 'The instant delivery service is not running on this server.', 0, 0, $capable);
        }
        $connected = array_sum(array_map(static fn (array $x): int => (int) ($x['connected'] ?? 0), $s));
        $limit = array_sum(array_map(static fn (array $x): int => (int) ($x['limit'] ?? 0), $s));
        $started = min(array_map(static fn (array $x): int => (int) ($x['started_at'] ?? 0), $s));
        $full = max(array_map(static fn (array $x): int => (int) ($x['last_full_at'] ?? 0), $s));
        if ($connected === 0) {
            // Agents get their ticket at a check-in, so silence means something only after a few of them.
            if ($capable > 0 && $started < time() - 1200) {
                return self::report(self::STATE_NOT_REACHABLE, $down, 'The service runs, but no agent has connected. Check that the web server forwards /api/v1/' . InstantProtocol::ENDPOINT . ' to it.', 0, $limit, $capable);
            }

            return self::report(self::STATE_WAITING, 'Instant delivery: ready, no agent connected yet', $capable > 0 ? 'Agents connect after their next check-in.' : 'No online agent supports it yet. Update the agents.', 0, $limit, $capable);
        }
        if ($full > time() - 900) {
            return self::report(self::STATE_FULL, 'Instant delivery: working, but full', 'The connection limit is reached; the other agents use their check-ins. Raise the limits of the web server and of the service.', $connected, $limit, $capable);
        }

        return self::report(self::STATE_WORKING, 'Instant delivery: working', '', $connected, $limit, $capable);
    }

    /** @return array{state:string,summary:string,detail:string,connected:int,limit:int,capable:int} */
    private static function report(string $state, string $summary, string $detail, int $connected = 0, int $limit = 0, int $capable = 0): array
    {
        return ['state' => $state, 'summary' => $summary, 'detail' => $detail, 'connected' => $connected, 'limit' => $limit, 'capable' => $capable];
    }

    /** Devices whose agent announced the capability and was seen within the offline limit. */
    private function capable(): int
    {
        try {
            return (int) $this->sql->val('SELECT COUNT(*) FROM endpoint_agent_devices d JOIN rmm_device_state s ON s.device_id = d.device_id WHERE d.revoked_at IS NULL AND d.retired_at IS NULL AND d.last_checkin_at > ? AND s.capabilities_json LIKE ?',
                [$this->sql->utcAt(-(int) $this->settings->get()['offline_after_s']), '%"' . InstantProtocol::CAP . '"%']);
        } catch (\Throwable) {
            return 0;
        }
    }

    /** @return list<array<string,mixed>> the processes that wrote their state a moment ago */
    private function fresh(): array
    {
        return array_values(array_filter($this->files?->statuses() ?? [], static fn (array $s): bool => $s['at'] >= time() - InstantProtocol::STATUS_FRESH_S));
    }

    private function lastSeen(): int
    {
        return max([0, ...array_map(static fn (array $s): int => $s['at'], $this->files?->statuses() ?? [])]);
    }

    /** @param list<int> $ids */
    private function send(string $kind, array $ids): void
    {
        if ($this->files === null || microtime(true) < $this->quietUntil) {
            return;
        }
        $at = (int) (microtime(true) * 1000);
        foreach (glob($this->files->dir . '/signal-*.sock') ?: [] as $path) {
            $sock = @stream_socket_client('udg://' . $path, $no, $why, 0.05);
            if ($sock === false) {
                continue;   // left behind by a process that is gone
            }
            stream_set_blocking($sock, false);
            foreach (array_chunk($ids, InstantProtocol::IDS_PER_MESSAGE) as $chunk) {
                $msg = (string) json_encode([$kind => $chunk, 'at' => $at]);
                for ($try = 0; @fwrite($sock, $msg) !== strlen($msg); ++$try) {
                    if ($try === 3) {
                        $this->quietUntil = microtime(true) + 1.0;   // its queue stays full: it does not read

                        break 2;
                    }
                    usleep(1000);
                }
            }
            fclose($sock);
        }
    }

    /**
     * Send to every process and wait for room in its queue.
     *
     * @param list<int> $ids
     */
    private function handOver(string $kind, array $ids): bool
    {
        if ($this->files === null) {
            return true;
        }
        $at = (int) (microtime(true) * 1000);
        $until = microtime(true) + self::HAND_OVER_S;
        $reached = 0;
        $all = true;
        foreach (glob($this->files->dir . '/signal-*.sock') ?: [] as $path) {
            $sock = @stream_socket_client('udg://' . $path, $no, $why, 0.05);
            if ($sock === false) {
                continue;   // left behind by a process that is gone; one that lives is missed below
            }
            ++$reached;
            stream_set_blocking($sock, false);
            foreach (array_chunk($ids, InstantProtocol::IDS_PER_MESSAGE) as $chunk) {
                $msg = (string) json_encode([$kind => $chunk, 'at' => $at]);
                while (@fwrite($sock, $msg) !== strlen($msg)) {
                    if (microtime(true) >= $until) {
                        $all = false;

                        break 2;
                    }
                    usleep(2000);
                }
            }
            fclose($sock);
        }

        return $all && $reached >= count($this->fresh());
    }
}
