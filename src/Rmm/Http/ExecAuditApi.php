<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Http;

use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Exec\ExecAuditReader;
use RivetCore\Rmm\Technician\ActionResult;

/**
 * The execution audit trail route of the technician REST API (1.0.0). {@see TechnicianApi} hands it the request after its own authentication and module checks;
 * the grant and the tenant rules are those of {@see ExecAuditReader} (`rmm.audit.read` or `rmm.admin`; a caller limited to some clients reads only theirs).
 *
 *   GET    endpoint_devices/exec_audit     newest first: {data: [{audit_id, event, created_at, actor_user_id, entity_type, entity_id, summary, data}], total, page,
 *                                          pages, per_page}; query: device_id, client_id, requested_by, approver_id, context, actual_context, result, event (one
 *                                          or more, comma separated), job_id, from, to, page, per_page (1 to 200, default 50)
 *
 * Errors are `{"error", "code"}`: 403 `forbidden` (audited), 405 `method_not_allowed`, 422 `invalid` (a filter of the wrong shape). A filter naming a client,
 * device or job outside the caller's clients answers an empty page, like one that does not exist.
 *
 * @api
 */
final class ExecAuditApi
{
    /** First path segments that are not a device id and belong here. */
    public const FLEET = ['exec_audit'];

    public function __construct(private readonly ExecAuditReader $reader)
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
        $filters = [];
        foreach (ExecAuditReader::FILTERS as $k) {
            if (isset($req->query[$k])) {
                $filters[$k] = $req->query[$k];
            }
        }
        $page = isset($req->query['page']) && ctype_digit($req->query['page']) ? (int) $req->query['page'] : 1;
        $per = isset($req->query['per_page']) && ctype_digit($req->query['per_page']) ? (int) $req->query['per_page'] : ExecAuditReader::DEFAULT_PER_PAGE;

        return self::result($this->reader->page($who, $filters, $page, $per));
    }

    private static function result(ActionResult $r): RmmResponse
    {
        if (!$r->ok) {
            return self::json($r->http, ['error' => $r->message, 'code' => $r->code]);
        }

        return self::json(200, ['data' => $r->data['rows'] ?? [], 'total' => $r->data['total'] ?? 0, 'page' => $r->data['page'] ?? 1, 'pages' => $r->data['pages'] ?? 1, 'per_page' => $r->data['per_page'] ?? 0]);
    }

    /** @param array<mixed> $data */
    private static function json(int $status, array $data): RmmResponse
    {
        return new RmmResponse($status, ['Content-Type' => 'application/json'], (string) json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES));
    }
}
