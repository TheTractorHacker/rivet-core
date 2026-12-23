<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Suspension;

use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Job\JobTypeRegistry;

/**
 * The enforcement side of the emergency suspension of remote script execution: is this device suspended, and is this job type one a suspension stops?
 * {@see \RivetCore\Rmm\Job\JobService} asks it when a job is created (every path: a manual or free-form run, the edition's saved scripts, a bulk run, an approved run,
 * a schedule, an automation rule) and again when it offers queued jobs to the agent.
 *
 * WHAT A SUSPENSION STOPS: the job types that execute script text on the device, that is every registered type with {@see \RivetCore\Rmm\Job\JobType::$requiresScript}
 * (`powershell`, `shell`, `python`). Check-ins, heartbeats, metrics, monitoring and checks, inventory, patch scans, agent updates and every other job type (collect,
 * reboot, the remote tools, patch and software jobs) are not touched, and a running script's result is still accepted.
 *
 * FAIL CLOSED: when the suspensions cannot be read (the table is missing because migration 0057 was not applied, or the database failed), every device counts as
 * suspended: nothing new is queued and queued script jobs are held (not cancelled) until the state can be read again.
 *
 * @api
 */
final class ExecutionGate
{
    public function __construct(
        private readonly SuspensionStore $store,
        private readonly JobTypeRegistry $registry,
        private readonly ?RmmAuditInterface $audit = null,
    ) {
    }

    /** True for a job type a suspension stops: one that executes script text on the device. */
    public function isExecutionType(string $type): bool
    {
        return $this->registry->get($type)?->requiresScript === true;
    }

    /** @return list<string> every registered job type a suspension stops */
    public function executionTypes(): array
    {
        return array_values(array_filter($this->registry->types(), fn (string $t): bool => $this->isExecutionType($t)));
    }

    /**
     * Null when script execution may proceed on this device, otherwise the suspension that stops it (the oldest active one reaching it: instance, client, site, group
     * or device). When the state cannot be read the answer is a suspension with id 0 and `unreadable` true.
     *
     * @param array<string,mixed> $dev an endpoint_agent_devices row
     * @return array<string,mixed>|null
     */
    public function check(array $dev): ?array
    {
        try {
            $all = $this->store->forDevice($dev);
        } catch (\Throwable $e) {
            error_log('rmm execution suspension state unreadable (' . get_class($e) . '): script jobs are held');

            return ['suspension_id' => 0, 'scope_type' => 'unknown', 'scope_id' => 0, 'client_id' => 0, 'reason' => '', 'unreadable' => true];
        }

        return $all[0] ?? null;
    }

    /**
     * The active instance-wide suspension, or null (an unreadable state answers like {@see check()}). Asked before work that reaches many devices at once (a run on a
     * target, an approval decision) so that nothing is asked for or used up while every device is suspended anyway.
     *
     * @return array<string,mixed>|null
     */
    public function instanceWide(): ?array
    {
        try {
            return $this->store->activeFor(SuspensionStore::SCOPE_INSTANCE, 0);
        } catch (\Throwable $e) {
            error_log('rmm execution suspension state unreadable (' . get_class($e) . '): script jobs are held');

            return ['suspension_id' => 0, 'scope_type' => 'unknown', 'scope_id' => 0, 'client_id' => 0, 'reason' => '', 'unreadable' => true];
        }
    }

    /**
     * The sentence a refused or cancelled script job carries.
     *
     * @param array<string,mixed> $suspension a {@see check()} answer
     */
    public static function message(array $suspension): string
    {
        if (!empty($suspension['unreadable'])) {
            return 'Script execution is held: the suspension state could not be read (has the database update been run?).';
        }
        $scope = (string) $suspension['scope_type'] === SuspensionStore::SCOPE_INSTANCE ? 'on this server' : 'for this ' . $suspension['scope_type'];

        return 'Script execution is suspended ' . $scope . ' (suspension #' . (int) $suspension['suspension_id'] . '). An administrator must lift the suspension first.';
    }

    /**
     * Audit the script jobs of one device that were still queued when the agent asked for work and were cancelled instead of being sent.
     *
     * @param array<string,mixed> $dev
     * @param list<string> $jobIds
     * @param array<string,mixed> $suspension
     */
    public function recordCancelledAtDelivery(array $dev, array $jobIds, array $suspension): void
    {
        if ($jobIds === [] || $this->audit === null) {
            return;
        }
        try {
            $this->audit->record('Job Cancelled (Execution Suspended)', count($jobIds) . ' queued script job(s) of device ' . (int) $dev['device_id'] . ' cancelled at delivery by suspension #'
                . (int) $suspension['suspension_id'] . ' (' . $suspension['scope_type'] . '): ' . implode(', ', array_slice($jobIds, 0, 5)) . (count($jobIds) > 5 ? ', ...' : ''),
                (int) $dev['client_id'], (int) ($dev['asset_id'] ?? 0));
        } catch (\RivetCore\Database\TransactionLostException $e) {
            throw $e;   // the caller's transaction is gone: it must not go on
        } catch (\Throwable $e) {
            error_log('rmm execution suspension: delivery audit not written (' . get_class($e) . ')');   // the agent's poll is never failed by the audit
        }
    }
}
