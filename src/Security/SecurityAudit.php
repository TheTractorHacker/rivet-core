<?php

declare(strict_types=1);

namespace RivetCore\Security;

use RivetCore\Audit\AuditService;

/**
 * Writes the Security module's audit events through the existing {@see AuditService} (hash chain included when the edition set it up). Without a
 * service nothing is written (a test or script). Metadata never carries a secret value: only names and ids.
 *
 * Event types: `security.integration.created`, `security.integration.updated`, `security.integration.deleted`, `security.finding.status_changed`.
 *
 * @api
 */
final class SecurityAudit
{
    public const INTEGRATION_CREATED = 'security.integration.created';
    public const INTEGRATION_UPDATED = 'security.integration.updated';
    public const INTEGRATION_DELETED = 'security.integration.deleted';
    public const FINDING_STATUS_CHANGED = 'security.finding.status_changed';

    public function __construct(private readonly ?AuditService $audit = null)
    {
    }

    /** @internal The service behind it, whose fan-out a repeated transaction holds back. */
    public function service(): ?AuditService
    {
        return $this->audit;
    }

    /** @param array<string,mixed> $metadata */
    public function record(string $eventType, ?int $actorUserId, string $entityType, int $entityId, string $summary, array $metadata = []): void
    {
        $this->audit?->log($eventType, $actorUserId, $entityType, $entityId, substr($eventType, (int) strrpos($eventType, '.') + 1), $summary, $metadata);
    }
}
