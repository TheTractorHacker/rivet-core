<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv;

/**
 * The wire and storage constants of the ClamAV provider. The job types and capability names are what the endpoint agent (`internal/clamav`) answers to; do
 * not rename them. ClamAV itself stays a separate program on the device: the agent only starts its command line tools.
 *
 * @api
 */
final class ClamAvProtocol
{
    public const PROVIDER = 'clamav';
    /** The sub-switch in `features_json` (needs `security_config` and `security_providers`). */
    public const FEATURE = 'clamav';

    // ---- job types (registry names, at most 20 characters) and the capability each needs
    public const JOB_STATUS = 'clamav_status';
    public const JOB_SCAN = 'clamav_scan';
    public const JOB_QUARANTINE = 'clamav_quarantine';
    public const JOB_TYPES = [self::JOB_STATUS, self::JOB_SCAN, self::JOB_QUARANTINE];
    public const CAP_STATUS = 'clamav:status';
    public const CAP_SCAN = 'clamav:scan';
    public const CAP_QUARANTINE = 'clamav:quarantine';
    /** Announced by an agent that checks the hash before it quarantines: it then accepts `sha256` on the quarantine job and answers `sha256_mismatch` for a file that changed. */
    public const CAP_SHA256 = 'clamav:sha256';
    /**
     * Announced by an agent that marks a scan finding `verified` only after a separate scan of exactly that file confirmed it, and that scans the file again before it
     * moves it into quarantine. Without it a finding is unproven (shown as unverified) and a quarantine of it is refused.
     */
    public const CAP_VERIFIED = 'clamav:verified';

    // ---- limits (the agent enforces the same ones)
    public const PATHS_MAX = 20;
    public const PATHS_MAX_CHARS = 1024;
    public const FINDINGS_DEFAULT = 200;
    public const FINDINGS_MAX = 500;
    public const MINUTES_DEFAULT = 60;
    public const MINUTES_MAX = 480;

    public const ACTIONS = ['quarantine', 'restore', 'delete', 'list'];
    public const ITEM_ID_RE = '/^[0-9a-f]{32}$/D';
    /** Title prefix of a finding that is not confirmed (flagged `unverified` by the agent, or without the agent's proof). */
    public const UNVERIFIED_PREFIX = 'Unverified detection: ';
    public const SHA256_RE = '/^[0-9a-f]{64}$/D';

    /** Signatures older than this are reported as stale. */
    public const SIGNATURES_STALE_AFTER_S = 3 * 86400;

    public static function isClamAvJob(string $type): bool
    {
        return in_array($type, self::JOB_TYPES, true);
    }

    /** An absolute, already clean path (POSIX or drive letter): no control character, no `.` or `..` element, no doubled or trailing separator. */
    public static function isCleanAbsolutePath(string $p): bool
    {
        if ($p === '' || strlen($p) > self::PATHS_MAX_CHARS || preg_match('/[\x00-\x1f\x7f]/', $p) === 1) {
            return false;
        }
        if ($p[0] === '/') {
            $rest = substr($p, 1);
        } elseif (preg_match('/^[A-Za-z]:[\\\\\/]/', $p) === 1) {
            $rest = str_replace('\\', '/', substr($p, 3));
        } else {
            return false;
        }
        if ($rest === '') {
            return true;
        }
        foreach (explode('/', $rest) as $part) {
            if ($part === '' || $part === '.' || $part === '..') {
                return false;
            }
        }

        return true;
    }
}
