<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Http;

use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Vuln\VulnActions;

/**
 * Vulnerability scanning routes of the technician REST API (needs the `vulnerability_scan` sub-switch: `409 feature_disabled` while it is off). {@see TechnicianApi} hands
 * these over after its own authentication and module checks. Read routes need `rmm.software.view` (and device view), the rescan `rmm.software.manage`; a device or client outside
 * the caller's clients is the same 404 as a missing one. Opt-in: the default device detail does not carry any of it.
 *
 *   GET    endpoint_devices/vulnerabilities                          fleet counters by severity, the advisories and software that affect the most devices, time to fix (client_id, limit)
 *   GET    endpoint_devices/vulnerabilities/advisories/{id}          one advisory: CVE ids, the CISA KEV entry, the devices it is open on
 *   GET    endpoint_devices/vulnerabilities/mutes                    mute and accept-risk rules
 *   GET    endpoint_devices/{id}/vulnerabilities                     counters, coverage and the findings of one device (status, min_severity, exploited, limit)
 *   POST   endpoint_devices/{id}/vulnerabilities/rescan              scan this device now
 *
 * @api
 */
final class VulnApi
{
    /** First path segments that are not a device id and belong here. */
    public const FLEET = ['vulnerabilities'];

    public function __construct(private readonly VulnActions $actions)
    {
    }

    /** @param list<string> $seg */
    public function fleet(RmmRequest $req, RmmPrincipal $who, array $seg): RmmResponse
    {
        if (strtoupper($req->method) !== 'GET') {
            return self::json(405, ['error' => 'Method not allowed', 'code' => 'method_not_allowed']);
        }
        $second = $seg[1] ?? null;
        if ($second === null) {
            $client = isset($req->query['client_id']) && ctype_digit($req->query['client_id']) ? (int) $req->query['client_id'] : null;

            return self::result($this->actions->fleet($who, $client, max(1, min(100, (int) ($req->query['limit'] ?? 20)))));
        }
        if ($second === 'mutes' && !isset($seg[2])) {
            return self::result($this->actions->mutes($who));
        }
        if ($second === 'advisories' && isset($seg[2]) && !isset($seg[3]) && preg_match('/^[A-Za-z0-9][A-Za-z0-9:._-]{0,63}$/D', $seg[2]) === 1) {
            return self::result($this->actions->advisory($who, $seg[2]));
        }

        return self::json(404, ['error' => 'Not found', 'code' => 'not_found']);
    }

    /** @param list<string> $seg [id, 'vulnerabilities', ...] */
    public function device(RmmRequest $req, RmmPrincipal $who, int $id, array $seg): RmmResponse
    {
        $m = strtoupper($req->method);
        $third = $seg[2] ?? null;
        if ($third === null) {
            if ($m !== 'GET') {
                return self::json(405, ['error' => 'Method not allowed', 'code' => 'method_not_allowed']);
            }
            $f = [];
            foreach (['status', 'min_severity'] as $k) {
                if (is_string($req->query[$k] ?? null) && $req->query[$k] !== '') {
                    $f[$k] = $req->query[$k];
                }
            }
            $f['exploited'] = in_array($req->query['exploited'] ?? null, ['1', 'true'], true);

            return self::result($this->actions->device($who, $id, $f, max(1, min(2000, (int) ($req->query['limit'] ?? 500)))));
        }
        if ($third === 'rescan' && !isset($seg[3])) {
            return $m === 'POST' ? self::result($this->actions->rescan($who, $id)) : self::json(405, ['error' => 'Method not allowed', 'code' => 'method_not_allowed']);
        }

        return self::json(404, ['error' => 'Not found', 'code' => 'not_found']);
    }

    private static function result(\RivetCore\Rmm\Technician\ActionResult $r): RmmResponse
    {
        if (!$r->ok) {
            return self::json($r->http, ['error' => $r->message, 'code' => $r->code] + $r->data);
        }

        return self::json($r->http, $r->data === [] ? ['ok' => true] : $r->data);
    }

    /** @param array<mixed> $data */
    private static function json(int $status, array $data): RmmResponse
    {
        return new RmmResponse($status, ['Content-Type' => 'application/json'], (string) json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE));
    }
}
