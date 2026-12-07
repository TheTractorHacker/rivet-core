<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Remote\Provider;

use RivetCore\Rmm\Mesh\MeshAgentService;
use RivetCore\Rmm\Mesh\MeshService;

/**
 * MeshCentral as a {@see RemoteAccessProvider}. A wrapper only: `launch()` and `redeem()` call the same {@see MeshService} methods the code called before providers existed,
 * and return what they return. Node mapping, the agent install and the control client stay in the Mesh classes.
 *
 * @api
 */
final class MeshRemoteProvider implements RemoteAccessProvider
{
    public const ID = 'mesh';

    public function __construct(private readonly MeshService $mesh, private readonly ?MeshAgentService $agents = null)
    {
    }

    public function id(): string
    {
        return self::ID;
    }

    public function launch(array $dev, string $username, int $userId, bool $force = false, string $view = 'desktop'): array
    {
        return $this->mesh->launch($dev, $username, $userId, $force, $view);
    }

    public function redeem(int $userId, string $userName, bool $once): array
    {
        $c = $this->mesh->consoleCredentials($userId, $userName, $once);
        if (!$c['ok']) {
            return ['ok' => false, 'code' => $c['code']];
        }

        return ['ok' => true, 'technician' => $c['account'], 'block' => ['server' => $c['server'], 'domain' => $c['domain'], 'cookie' => $c['cookie'], 'userid' => $c['userid']]];
    }

    public function capabilities(array $dev): array
    {
        $mapped = $this->mesh->nodeFor((int) $dev['device_id']) !== null;

        return ['desktop' => $mapped, 'terminal' => $mapped, 'files' => $mapped, 'audio' => false, 'privacy' => false];
    }

    public function ready(array $dev): array
    {
        if (!$this->mesh->isConfigured()) {
            return ['ready' => false, 'code' => 'not_configured', 'message' => 'Remote access through MeshCentral is not configured.'];
        }
        if ($dev['revoked_at'] !== null || $dev['retired_at'] !== null) {
            return ['ready' => false, 'code' => 'device_retired', 'message' => 'This device is retired or revoked.'];
        }
        if ($this->mesh->nodeFor((int) $dev['device_id']) === null) {
            return ['ready' => false, 'code' => 'unmapped', 'message' => 'This device is not mapped to a MeshCentral node yet. An administrator can map it on the device page.'];
        }

        return ['ready' => true, 'code' => 'ok', 'message' => 'Ready.'];
    }

    public function install(array $dev): array
    {
        if ($this->agents === null) {
            return ['ok' => false, 'code' => 'not_configured', 'message' => 'The MeshCentral agent install is not available.'];
        }
        $why = $this->agents->installRefusal();

        return $why === null ? ['ok' => true, 'code' => 'ok', 'message' => 'The MeshCentral agent can be installed.'] : ['ok' => false, 'code' => 'not_configured', 'message' => $why];
    }

    public function end(string $sessionId): array
    {
        return ['ok' => false, 'code' => 'unsupported', 'message' => 'MeshCentral sessions cannot be ended from here; the Mesh relay logs are the record.'];
    }

    public function evidence(string $sessionId): array
    {
        return ['provider' => self::ID, 'session_id' => $sessionId, 'source' => 'mesh_relay_logs', 'provenance' => 'not_held_by_core', 'events' => []];
    }
}
