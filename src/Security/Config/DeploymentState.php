<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

/**
 * The deployment states of the design, exactly these thirteen. `successful` is reached only through the agent's verification record, never by a bare transition.
 *
 * @api
 */
enum DeploymentState: string
{
    case Draft = 'draft';
    case AwaitingApproval = 'awaiting_approval';
    case Scheduled = 'scheduled';
    case Queued = 'queued';
    case Offline = 'offline';
    case Downloading = 'downloading';
    case Validating = 'validating';
    case Applying = 'applying';
    case Verifying = 'verifying';
    case Successful = 'successful';
    case Failed = 'failed';
    case RolledBack = 'rolled_back';
    case Canceled = 'canceled';

    /** @return list<self> */
    public function next(): array
    {
        return match ($this) {
            self::Draft => [self::AwaitingApproval, self::Scheduled, self::Queued, self::Canceled],
            self::AwaitingApproval => [self::Draft, self::Scheduled, self::Queued, self::Canceled],
            self::Scheduled => [self::Queued, self::Canceled],
            self::Queued => [self::Downloading, self::Offline, self::Canceled],
            self::Offline => [self::Queued, self::Canceled],
            self::Downloading => [self::Validating, self::Offline, self::Failed],
            self::Validating => [self::Applying, self::Failed],
            self::Applying => [self::Verifying, self::Failed],
            self::Verifying => [self::Successful, self::Failed],
            self::Failed => [self::RolledBack, self::Queued],
            self::Successful => [self::RolledBack],
            self::RolledBack, self::Canceled => [],
        };
    }

    public function canGoTo(self $to): bool
    {
        return in_array($to, $this->next(), true);
    }

    /** Throws {@see \LogicException} for a move the table does not list. */
    public function assertCanGoTo(self $to): void
    {
        if (!$this->canGoTo($to)) {
            throw new \LogicException('A deployment cannot go from ' . $this->value . ' to ' . $to->value . '.');
        }
    }

    public function isTerminal(): bool
    {
        return $this->next() === [];
    }

    /** On a device and still moving (the agent holds it). */
    public function inFlight(): bool
    {
        return in_array($this, [self::Downloading, self::Validating, self::Applying, self::Verifying], true);
    }
}
