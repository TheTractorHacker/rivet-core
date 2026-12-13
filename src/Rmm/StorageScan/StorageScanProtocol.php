<?php

declare(strict_types=1);

namespace RivetCore\Rmm\StorageScan;

/**
 * The wire and storage constants of the storage scan (RMM Storage tab, issue #149). Like the Phase 6 constants they live apart from {@see \RivetCore\Rmm\RmmProtocol},
 * which is pinned: nothing here changes an existing value, and the job type is not part of the frozen `RemoteProtocol::JOB_TYPES` list.
 *
 * @api
 */
final class StorageScanProtocol
{
    /** Job type (registry name, at most 20 characters). The issue proposed `storage.scan`; every registered type is snake_case, so this one is too. */
    public const JOB = 'storage_scan';
    /** The capability an agent announces when it can run the scan (the ordinary `job:storage_scan` flag is announced too). Withdrawn by the agent's `disable_remote`. */
    public const CAP = 'remote:storage';
    /** The RMM sub-switch (RmmSettings::FEATURES), default off. */
    public const FEATURE = 'storage_scan';

    public const DEPTH_DEFAULT = 2;
    public const DEPTH_MAX = 4;
    public const TOP_DEFAULT = 20;
    public const TOP_MAX = 100;
    public const BUDGET_DEFAULT_S = 600;
    public const BUDGET_MIN_S = 5;
    public const BUDGET_MAX_S = 1800;
    public const MOUNTS_MAX = 16;
    public const PATH_MAX = 1000;

    /** Scheduled scans: a device is scanned again after this many days unless its client says otherwise (0 on the client = on demand only). */
    public const INTERVAL_DAYS_DEFAULT = 7;
    public const INTERVAL_DAYS_MAX = 90;
    /** A volume at or above this used percentage carries a warning unless its client says otherwise. */
    public const WARN_PCT_DEFAULT = 90;
    /** Scans kept per device (the latest one and the one before it, for the "grew by" column). */
    public const KEEP_SCANS = 2;
    /** Devices the scheduler queues per run, so a fleet is spread over several runs instead of arriving at once. */
    public const SCHEDULE_BATCH = 25;
    /** The largest stored result (the agent caps its own output well below this). */
    public const RESULT_MAX_BYTES = 262144;
    /** Days of metric history the trend reads. */
    public const TREND_DAYS = 30;
    public const TREND_POINTS = 60;

    public const VOLUME_STATUSES = ['ok', 'partial', 'skipped'];
}
