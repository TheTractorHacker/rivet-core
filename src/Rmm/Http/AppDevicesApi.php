<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Http;

use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Technician\ActionResult;
use RivetCore\Rmm\Technician\AppDevicesActions;

/**
 * The computers behind a row of the "apps to update" lists (mounted by {@see TechnicianApi}):
 *
 *   GET    endpoint_devices/app_devices    kind = update | vulnerability | wazuh, key (the row's key in its list: the update id, the software name, the Wazuh app key), client_id,
 *                                          state, q (part of the host name), sort = hostname|state|version|last_seen_at, dir = asc|desc, limit (1 to 100, default 50), offset
 *
 * One shape for the three kinds, the access of the list each belongs to, an unknown key and one that belongs only to other clients the same 404; see {@see AppDevicesActions}.
 *
 * @api
 */
final class AppDevicesApi
{
    /** First path segments that are not a device id and belong here. */
    public const FLEET = ['app_devices'];

    public function __construct(private readonly AppDevicesActions $actions)
    {
    }

    /** @param list<string> $seg */
    public function fleet(RmmRequest $req, RmmPrincipal $who, array $seg): RmmResponse
    {
        if (isset($seg[1])) {
            return self::json(404, ['error' => 'Not found', 'code' => 'not_found']);
        }
        if (strtoupper($req->method) !== 'GET') {
            return self::json(405, ['error' => 'Method not allowed', 'code' => 'method_not_allowed']);
        }
        $r = $this->actions->devices($who, $req->query);

        return self::json($r->http, $r->ok ? $r->data : ['error' => $r->message, 'code' => $r->code] + $r->data);
    }

    /** @param array<string,mixed> $data */
    private static function json(int $status, array $data): RmmResponse
    {
        return new RmmResponse($status, ['Content-Type' => 'application/json'], (string) json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE));
    }
}
