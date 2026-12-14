<?php

declare(strict_types=1);

namespace RivetCore\Tests\Support;

use RivetCore\Rmm\Remote\Provider\RemoteAccessProvider;

/** A remote access provider for tests only: no network, no database. Remembers the calls it got. A device row with `device_id` 1 is ready; any other is not. */
final class FakeRemoteProvider implements RemoteAccessProvider
{
    /** @var list<string> */
    public array $calls = [];

    public function __construct(private readonly string $id = 'fake')
    {
    }

    public function id(): string
    {
        return $this->id;
    }

    public function launch(array $dev, string $username, int $userId, bool $force = false, string $view = 'desktop'): array
    {
        $this->calls[] = 'launch';
        if ((int) ($dev['device_id'] ?? 0) !== 1) {
            return ['ok' => false, 'code' => 'unmapped', 'message' => 'Not ready.'];
        }

        return ['ok' => true, 'code' => 'ok', 'message' => 'Opening the remote session.', 'url' => 'https://fake.example/session', 'session_id' => str_repeat('a', 16)];
    }

    public function redeem(int $userId, string $userName, bool $once): array
    {
        $this->calls[] = 'redeem';

        return ['ok' => true, 'technician' => 'fake-' . $userId, 'block' => ['token' => 'fake-token']];
    }

    public function capabilities(array $dev): array
    {
        $r = (int) ($dev['device_id'] ?? 0) === 1;

        return ['desktop' => $r, 'terminal' => false, 'files' => false, 'audio' => false, 'privacy' => false];
    }

    public function ready(array $dev): array
    {
        return (int) ($dev['device_id'] ?? 0) === 1
            ? ['ready' => true, 'code' => 'ok', 'message' => 'Ready.']
            : ['ready' => false, 'code' => 'unmapped', 'message' => 'Not ready.'];
    }

    public function install(array $dev): array
    {
        return ['ok' => true, 'code' => 'ok', 'message' => 'Nothing to install.'];
    }

    public function end(string $sessionId): array
    {
        $this->calls[] = 'end';

        return ['ok' => true, 'code' => 'ok', 'message' => 'Ended.'];
    }

    public function evidence(string $sessionId): array
    {
        return ['provider' => $this->id, 'session_id' => $sessionId, 'source' => 'fake', 'provenance' => 'test', 'events' => []];
    }
}
