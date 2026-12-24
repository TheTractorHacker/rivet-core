<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Instant;

/**
 * The directory the web application and the always-on process share (for example /run/rivetit-instant): the ticket key, the
 * socket of the web server, one message socket and one state file per process. Its permissions are the access control: only the service, the web application and the web server
 * may enter it.
 * Nothing in it needs a backup; a new key only means that agents connect again after their next check-in.
 *
 * @internal
 */
final class InstantFiles
{
    public function __construct(public readonly string $dir)
    {
    }

    /** Where the web server hands over the agents' requests. */
    public function agents(): string
    {
        return $this->dir . '/agents.sock';
    }

    public function socket(int $shard): string
    {
        return $this->dir . '/signal-' . $shard . '.sock';
    }

    public function status(int $shard): string
    {
        return $this->dir . '/status-' . $shard . '.json';
    }

    /** The ticket key, '' when there is none (yet). */
    public function key(): string
    {
        $k = is_file($this->dir . '/key') ? @file_get_contents($this->dir . '/key') : false;
        $k = $k === false ? '' : trim($k);

        return preg_match('/^[0-9a-f]{64}$/D', $k) === 1 ? $k : '';
    }

    /** Create the key when it is missing (the process does this at its start). */
    public function ensureKey(): string
    {
        $k = $this->key();
        if ($k !== '') {
            return $k;
        }
        $k = bin2hex(random_bytes(32));
        $this->write($this->dir . '/key', $k . "\n");

        return $k;
    }

    /**
     * Replace the key: every ticket made so far is refused, also after a restart of the service. The running processes notice it within about a second
     * ({@see InstantShard}). Only when the new file belongs to the same user as the old one, or the service might not be able to read it. False: nothing was changed.
     */
    public function rotateKey(): bool
    {
        $path = $this->dir . '/key';
        $new = $path . '.new.' . bin2hex(random_bytes(4)) . '.tmp';
        if (!$this->write($new, bin2hex(random_bytes(32)) . "\n")) {
            @unlink($new);

            return false;
        }
        clearstatcache();
        if ((is_file($path) && fileowner($path) !== fileowner($new)) || !@rename($new, $path)) {
            @unlink($new);

            return false;
        }

        return true;
    }

    /** Replace a file in one step, readable by its owner and group only. */
    public function write(string $path, string $data): bool
    {
        $tmp = $path . '.' . getmypid() . '.tmp';
        $old = umask(0027);
        $ok = @file_put_contents($tmp, $data) === strlen($data) && @rename($tmp, $path);
        umask($old);

        return $ok;
    }

    /** Remove what an earlier start left behind (the key stays). */
    public function clean(): void
    {
        foreach ([...(glob($this->dir . '/*.sock') ?: []), ...(glob($this->dir . '/status-*.json') ?: []), ...(glob($this->dir . '/*.tmp') ?: [])] as $f) {
            @unlink($f);
        }
    }

    /** @return list<array<string,mixed>> the state files that can be read, whatever their age */
    public function statuses(): array
    {
        $out = [];
        foreach (glob($this->dir . '/status-*.json') ?: [] as $f) {
            $d = json_decode((string) @file_get_contents($f), true);
            if (is_array($d) && is_int($d['at'] ?? null)) {
                $out[] = $d;
            }
        }

        return $out;
    }
}
