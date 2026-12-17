<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Http;

use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmAuthorizer;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Device\DeviceRepository;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Security\SecurityOverviewService;

/**
 * Read-only Security dashboard routes of the technician REST API. {@see TechnicianApi} hands these over after its own authentication and module checks.
 * The `security_config` switch is the gate: while it is off every route is a `404 disabled`, as if it did not exist. The caller needs `rmm.device.view` (403
 * otherwise) and the `security.view` ability on each client it reads (the edition's policy, through {@see SecurityOverviewService}); a client or device outside the
 * caller's clients, or one it may not view security for, is the same 404 as a missing one. Nothing here changes data. JSON shapes: docs/modules/security-dashboard.md.
 *
 *   GET    endpoint_devices/security               the overview for every client the caller may see, or one (client_id)
 *   GET    endpoint_devices/{id}/security          the Security tab of one device (limit = most findings listed, 1 to 200)
 *
 * @api
 */
final class SecurityApi
{
    /** First path segments that are not a device id and belong here. */
    public const FLEET = ['security'];

    public function __construct(
        private readonly RmmAuthorizer $authz,
        private readonly SecurityOverviewService $service,
        private readonly RmmSettings $settings,
        private readonly DeviceRepository $devices,
    ) {
    }

    /** @param list<string> $seg */
    public function fleet(RmmRequest $req, RmmPrincipal $who, array $seg): RmmResponse
    {
        if (($gate = $this->gate($req, $who)) !== null) {
            return $gate;
        }
        if (isset($seg[1])) {
            return self::json(404, ['error' => 'Not found', 'code' => 'not_found']);
        }
        $client = null;
        if (isset($req->query['client_id'])) {
            if (!ctype_digit((string) $req->query['client_id']) || (int) $req->query['client_id'] <= 0) {
                return self::json(404, ['error' => 'Not found', 'code' => 'not_found']);
            }
            $client = (int) $req->query['client_id'];
        }
        $visible = $this->authz->visibleClientIds($who->userId);
        if ($client !== null && $this->service->scope($who->userId, $visible, $client) === []) {
            return self::json(404, ['error' => 'Not found', 'code' => 'not_found']);
        }

        return self::json(200, $this->service->overview($who->userId, $visible, $client));
    }

    /** @param list<string> $seg [id, 'security'] */
    public function device(RmmRequest $req, RmmPrincipal $who, int $id, array $seg): RmmResponse
    {
        if (($gate = $this->gate($req, $who)) !== null) {
            return $gate;
        }
        $notFound = self::json(404, ['error' => 'Device not found.', 'code' => 'not_found']);
        if (isset($seg[2])) {
            return $notFound;
        }
        $dev = $this->devices->find($id);
        $client = $dev === null ? 0 : (int) $dev['client_id'];
        if ($dev === null || $client <= 0 || !$this->authz->clientOk($who->userId, $client) || $this->authz->check($who->userId, RmmAbility::DEVICE_VIEW, $client) !== null) {
            return $notFound;
        }
        $data = $this->service->deviceSecurity($who->userId, $client, $id, max(1, min(200, (int) ($req->query['limit'] ?? 50))));

        return $data === null ? $notFound : self::json(200, $data);
    }

    private function gate(RmmRequest $req, RmmPrincipal $who): ?RmmResponse
    {
        if (strtoupper($req->method) !== 'GET') {
            return self::json(405, ['error' => 'Method not allowed', 'code' => 'method_not_allowed']);
        }
        if (!$this->settings->featureOn('security_config')) {
            return self::json(404, ['error' => 'Security is not enabled.', 'code' => 'disabled']);
        }
        if (($denied = $this->authz->check($who->userId, RmmAbility::DEVICE_VIEW, 0)) !== null) {
            return self::json(403, ['error' => $denied, 'code' => 'forbidden']);
        }

        return null;
    }

    /** @param array<mixed> $data */
    private static function json(int $status, array $data): RmmResponse
    {
        return new RmmResponse($status, ['Content-Type' => 'application/json'], (string) json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE | JSON_PRESERVE_ZERO_FRACTION));
    }
}
