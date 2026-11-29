<?php

declare(strict_types=1);

namespace RivetCore\Retention;

use RivetCore\Audit\AuditChainCheckpoints;
use RivetCore\Compliance\RetentionPolicy;
use RivetCore\Database\DatabaseInterface;
use RivetCore\Security\SecurityBaseline;

/**
 * Prunes the Core-owned log tables so they cannot grow without bound. The edition decides the horizons (in days) and when
 * to call it (its hourly cron); a horizon below 1 means "keep everything" for that table. Use
 * Compliance\RetentionPolicy::effectiveDays() to turn a stored setting into the horizon to pass here, so a compliance
 * preset's minimum is always honoured.
 *
 * The audit horizon is clamped to at least {@see SecurityBaseline::MIN_AUDIT_RETENTION_DAYS} (90) inside prune() and plan(): a smaller value, including one
 * from an edition that did not call SecurityBaseline::auditRetentionDays(), still keeps 90 days. Webhook deliveries and jobs have no such floor.
 *
 * Only these rows are ever deleted, with fixed SQL (no identifiers come from the caller):
 *  - audit_events older than the audit horizon (which may differ from the others);
 *  - webhook_deliveries older than the horizon;
 *  - integration_jobs that are finished (completed or dead_letter) and older than the horizon.
 * Pending and running jobs are never touched.
 *
 * After deleting audit rows it records a checkpoint for the audit hash chain (Audit\AuditChainCheckpoints), so the chain still verifies
 * from its new oldest row; the audit rows are deleted oldest first so the remaining chain stays contiguous.
 *
 * A module whose own records are pruned on a longer horizon and whose history then lives only in the audit trail raises the audit horizon with
 * {@see withAuditFloor()} (1.0.0: the RMM execution audit trail must outlive the job and approval rows it replaces, see
 * {@see \RivetCore\Rmm\RmmModule::execAuditRetentionDays()}). The trail is pruned as a whole, oldest first (a hole would break the hash chain), so the floor
 * applies to every audit row.
 *
 * @api
 */
final class RetentionService
{
    private int $auditFloor = 0;

    /**
     * @param string|null $profile compliance preset (Compliance\RetentionPolicy); when set, every horizon is raised to that preset's
     *                             floor for its kind inside prune()/plan(), so a caller cannot delete audit rows younger than the floor
     */
    public function __construct(private DatabaseInterface $database, private ?string $profile = null)
    {
    }

    /** Rows deleted per statement, so a large table never holds a long lock. */
    public const DEFAULT_BATCH = 5000;

    /**
     * A copy that never prunes audit rows younger than `$days` (on top of the baseline floor and any compliance preset); the highest floor given wins, 0 or less
     * adds none. A horizon below 1 ("keep everything") is left alone. Example: `->withAuditFloor($rmm->execAuditRetentionDays())`.
     */
    public function withAuditFloor(int $days): self
    {
        $copy = clone $this;
        $copy->auditFloor = max($this->auditFloor, $days);

        return $copy;
    }

    /**
     * @param int $days horizon for webhook deliveries and finished jobs (and for the audit trail when $auditDays is null)
     * @param int|null $auditDays separate horizon for the audit trail; null means "same as $days"
     * @param int|null $deliveryDays separate horizon for webhook deliveries; null means "same as $days"
     * @param int|null $jobDays separate horizon for completed/dead-letter jobs; null means "same as $days"
     * @param int $batchSize rows removed per DELETE statement (the loop repeats until a table is clear)
     * @return array<string,int> rows deleted per table; a table whose horizon is below 1 is skipped and not listed
     */
    public function prune(int $days, ?int $auditDays = null, ?int $deliveryDays = null, ?int $jobDays = null, int $batchSize = self::DEFAULT_BATCH): array
    {
        $batchSize = max(1, $batchSize);
        $deleted = [];
        foreach ($this->targets($days, $auditDays, $deliveryDays, $jobDays) as $table => [$where, $params]) {
            $total = 0;
            do {
                $n = $this->database->execute("DELETE FROM {$table} WHERE {$where}" . ($table === 'audit_events' ? ' ORDER BY audit_id' : '') . " LIMIT {$batchSize}", $params)->affectedRows;
                $total += $n;
            } while ($n >= $batchSize);
            $deleted[$table] = $total;
            if ($table === 'audit_events' && $total > 0) {
                // Keeps the audit hash chain verifiable across the prune (a no-op when the chain is not in use).
                AuditChainCheckpoints::record($this->database, $total);
            }
        }

        return $deleted;
    }

    /**
     * Dry run: how many rows prune() with the same arguments WOULD delete, per table, without deleting anything.
     *
     * @return array<string,int>
     */
    public function plan(int $days, ?int $auditDays = null, ?int $deliveryDays = null, ?int $jobDays = null): array
    {
        $out = [];
        foreach ($this->targets($days, $auditDays, $deliveryDays, $jobDays) as $table => [$where, $params]) {
            $out[$table] = (int) ($this->database->fetchOne("SELECT COUNT(*) AS c FROM {$table} WHERE {$where}", $params)['c'] ?? 0);
        }

        return $out;
    }

    /** @return array<string, array{0:string, 1:list<string>}> table => [fixed WHERE clause, params] for every table with a horizon of 1+ days */
    private function targets(int $days, ?int $auditDays, ?int $deliveryDays, ?int $jobDays): array
    {
        $horizons = [
            'audit_events' => $auditDays ?? $days,
            'webhook_deliveries' => $deliveryDays ?? $days,
            'integration_jobs' => $jobDays ?? $days,
        ];
        if ($this->profile !== null) {
            $kinds = ['audit_events' => RetentionPolicy::KIND_AUDIT, 'webhook_deliveries' => RetentionPolicy::KIND_DELIVERIES, 'integration_jobs' => RetentionPolicy::KIND_JOBS];
            foreach ($horizons as $table => $d) {
                $horizons[$table] = RetentionPolicy::effectiveDaysFor($this->profile, $kinds[$table], $d);
            }
        }
        // The baseline floor holds here too, so an edition that forgets SecurityBaseline::auditRetentionDays() still cannot prune audit rows younger than 90 days.
        // A horizon below 1 keeps meaning "keep everything" and is left alone.
        if ($horizons['audit_events'] >= 1) {
            $horizons['audit_events'] = max($horizons['audit_events'], SecurityBaseline::MIN_AUDIT_RETENTION_DAYS, $this->auditFloor);
        }
        if (max($horizons) < 1) {
            return [];
        }

        // The database clock, so the horizon agrees with the timestamps it wrote (see JobQueue).
        $now = $this->database->fetchOne('SELECT NOW() AS n');
        $cutoff = static fn (int $d): string => (new \DateTimeImmutable((string) ($now['n'] ?? 'now')))->modify("-{$d} days")->format('Y-m-d H:i:s');

        $out = [];
        if ($horizons['audit_events'] >= 1) {
            $out['audit_events'] = ['created_at < ?', [$cutoff($horizons['audit_events'])]];
        }
        if ($horizons['webhook_deliveries'] >= 1) {
            $out['webhook_deliveries'] = ['created_at < ?', [$cutoff($horizons['webhook_deliveries'])]];
        }
        if ($horizons['integration_jobs'] >= 1) {
            $out['integration_jobs'] = ["status IN ('completed', 'dead_letter') AND created_at < ?", [$cutoff($horizons['integration_jobs'])]];
        }

        return $out;
    }
}
