<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Http;

use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Suspension\SuspensionActions;
use RivetCore\Rmm\Technician\ActionResult;

/**
 * The emergency-suspension routes of the technician REST API. {@see TechnicianApi} hands these to it after its own authentication and module checks; the grants and
 * the tenant rules are those of {@see SuspensionActions} (`rmm.exec.suspend` to suspend and resume, `rmm.device.view` to read). Every route is additive. A write route
 * asks the role-level ability BEFORE it reads the body (CORE-API-7), and that refusal is audited like every other.
 *
 *   GET    endpoint_devices/suspensions                     the suspensions the caller may see, newest first (include_lifted=1, scope_type, limit, offset)
 *   POST   endpoint_devices/suspensions                     {scope_type: instance|client|site|group|device, scope_id?, client_id? (sites), reason} -> 201 {suspension, cancelled_jobs, delivered_jobs}
 *   GET    endpoint_devices/suspensions/{id}                one suspension
 *   POST   endpoint_devices/suspensions/{id}/resume         {reason} -> 200 {suspension}
 *   GET    endpoint_devices/{id}/suspension                 is script execution suspended for this device, and by which suspensions
 *
 * Errors are `{"error", "code"}`: 403 `forbidden`, 404 `not_found` (also for a scope outside the caller's clients), 409 `conflict` (already suspended, with
 * `suspension_id`; already lifted), 422 `invalid`.
 *
 * @api
 */
final class SuspensionApi
{
    /** First path segments that are not a device id and belong here. */
    public const FLEET = ['suspensions'];

    public function __construct(private readonly SuspensionActions $actions)
    {
    }

    /**
     * @param list<string> $seg
     */
    public function fleet(RmmRequest $req, RmmPrincipal $who, array $seg): RmmResponse
    {
        $m = strtoupper($req->method);
        $id = $seg[1] ?? null;
        if ($id === null) {
            if ($m === 'GET') {
                $limit = max(1, min(500, (int) ($req->query['limit'] ?? 100)));
                $offset = max(0, (int) ($req->query['offset'] ?? 0));

                return self::result($this->actions->list($who, ['include_lifted' => $req->query['include_lifted'] ?? null, 'scope_type' => $req->query['scope_type'] ?? null], $limit, $offset));
            }
            if ($m === 'POST') {
                if (($pre = $this->actions->precheck($who, 'suspend')) !== null) {
                    return self::result($pre);
                }
                [$in, $bad] = $this->body($req);

                return $bad ?? self::result($this->actions->suspend($who, $in));
            }

            return self::method();
        }
        if (!ctype_digit($id) || strlen($id) > 10) {
            return self::notFound();
        }
        $sid = (int) $id;
        $op = $seg[2] ?? null;
        if ($op === null && !isset($seg[2])) {
            return $m === 'GET' ? self::result($this->actions->get($who, $sid)) : self::method();
        }
        if ($op === 'resume' && !isset($seg[3])) {
            if ($m !== 'POST') {
                return self::method();
            }
            if (($pre = $this->actions->precheck($who, 'resume')) !== null) {
                return self::result($pre);
            }
            [$in, $bad] = $this->body($req);

            return $bad ?? self::result($this->actions->resume($who, $sid, $in));
        }

        return self::notFound();
    }

    /**
     * A route under a device. Returns null for a path this class does not own.
     *
     * @param list<string> $seg [device id, 'suspension', ...]
     */
    public function device(RmmRequest $req, RmmPrincipal $who, int $id, array $seg): ?RmmResponse
    {
        if (($seg[1] ?? '') !== 'suspension') {
            return null;
        }
        if (isset($seg[2])) {
            return self::notFound();
        }

        return strtoupper($req->method) === 'GET' ? self::result($this->actions->deviceState($who, $id)) : self::method();
    }

    /** @return array{0:array<string,mixed>,1:?RmmResponse} */
    private function body(RmmRequest $req): array
    {
        if ($req->declaredLength !== null && $req->declaredLength > TechnicianApi::MAX_BODY) {
            return [[], self::json(413, ['error' => 'Request body too large.', 'code' => 'too_large'])];
        }
        $raw = $req->bodyStream === null ? '' : stream_get_contents($req->bodyStream, TechnicianApi::MAX_BODY + 1);
        if ($raw === false || strlen($raw) > TechnicianApi::MAX_BODY) {
            return [[], self::json(413, ['error' => 'Request body too large.', 'code' => 'too_large'])];
        }
        if ($raw === '') {
            return [[], null];
        }
        $body = json_decode($raw, true);
        if (!is_array($body) || (array_is_list($body) && $body !== [])) {
            return [[], self::json(400, ['error' => 'Request body must be a JSON object'])];
        }

        /** @var array<string,mixed> $body */
        return [$body, null];
    }

    private static function result(ActionResult $r): RmmResponse
    {
        if (!$r->ok) {
            return self::json($r->http, ['error' => $r->message, 'code' => $r->code] + $r->data);
        }

        return self::json($r->http, $r->data === [] ? ['ok' => true] : $r->data);
    }

    private static function method(): RmmResponse
    {
        return self::json(405, ['error' => 'Method not allowed', 'code' => 'method_not_allowed']);
    }

    private static function notFound(): RmmResponse
    {
        return self::json(404, ['error' => 'Not found', 'code' => 'not_found']);
    }

    /** @param array<mixed> $data */
    private static function json(int $status, array $data): RmmResponse
    {
        return new RmmResponse($status, ['Content-Type' => 'application/json'], (string) json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE));
    }
}
