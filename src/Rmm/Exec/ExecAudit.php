<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Exec;

use RivetCore\Audit\AuditService;
use RivetCore\Rmm\Contracts\RmmAuditInterface;

/**
 * The audit events of the execution contexts: a permission denial, a request for approval, each approval step, a rejection, a self-approval and a policy
 * change. Each is written twice when it can be:
 *
 *  - as the module's usual free-text line ({@see RmmAuditInterface}, the edition's activity log), with the same action names as before for the events that
 *    already existed ("Job Denied", "Approval Requested", "Approval Granted", "Approval Rejected");
 *  - as a structured `audit_events` row through Core's {@see AuditService} (event type `rmm.exec.<event>`, the acting user, the entity and a metadata object),
 *    when the edition gave the module one (option `audit_service`). Metadata never carries a script body, a parameter value or a secret: script ids, versions and
 *    the FULL SHA-256 of the text, contexts, stages, clients, devices and reason codes only; AuditService redacts secret-named keys on top.
 *
 * A structured write that fails is logged and never fails the action (the free-text line is the module's existing contract and still throws).
 *
 * @api
 */
final class ExecAudit
{
    public function __construct(private readonly RmmAuditInterface $audit, private readonly ?AuditService $structured = null)
    {
    }

    /**
     * @param string $event the structured event (`denied`, `approval_requested`, `approval_step`, `approval_granted`, `approval_rejected`, `self_approved`, `policy_changed`, ...)
     * @param string|null $action the free-text action ("Job Denied"); null writes the structured row only
     * @param array<string,mixed> $meta
     */
    public function event(string $event, ?string $action, string $description, int $actorUserId, int $clientId, int $entityId, string $entityType, mixed $entityRef, array $meta = []): void
    {
        if ($action !== null) {
            $this->audit->record($action, $description, $clientId, $entityId);
        }
        if ($this->structured === null) {
            return;
        }
        try {
            $this->structured->log('rmm.exec.' . $event, $actorUserId > 0 ? $actorUserId : null, $entityType, $entityRef, $event, $description, $meta + ['client_id' => $clientId]);
        } catch (\Throwable $e) {
            error_log('rmm exec audit (structured): ' . get_class($e));
        }
    }
}
