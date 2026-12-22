<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv;

use RivetCore\Security\SecurityFinding;

/**
 * The outcomes the ClamAV provider records on a finding when a request did not go through (see {@see FindingDetail}), and the fixed sentences for them. Every
 * sentence is written here: nothing a device sends is copied into one (a reason is a closed code of `[a-z0-9_]`, and an unknown code is shown as such).
 *
 * @api
 */
final class FindingOutcome
{
    /** The quarantine did not happen (the file was not moved). The finding stays as it was (open). */
    public const QUARANTINE_FAILED = 'quarantine_failed';
    /** The file no longer has the hash recorded at scan time, so the agent did not move it. The finding stays open; scan again for a current one. */
    public const FILE_CHANGED = 'file_changed';
    /** The file was moved into quarantine but other hard links to the same content remain on the device. The finding stays open. */
    public const LINKS_REMAIN = 'quarantined_links_remain';
    /** A restore of the finding's quarantined file did not happen (the file is still held). */
    public const RESTORE_FAILED = 'restore_failed';
    /** A delete of the finding's quarantined file did not happen (the file is still held). */
    public const DELETE_FAILED = 'delete_failed';

    public const ALL = [self::QUARANTINE_FAILED, self::FILE_CHANGED, self::LINKS_REMAIN, self::RESTORE_FAILED, self::DELETE_FAILED];

    /** Finding marks, see {@see markOf()}. */
    public const MARK_CONFIRMED = 'confirmed';
    public const MARK_UNVERIFIED = 'unverified';
    public const MARK_UNLISTED = 'unlisted';

    private const REASONS = [
        'sha256_mismatch' => 'the file changed after the scan (its SHA-256 no longer matches the one recorded)',
        'changed' => 'the file changed while it was being moved',
        'link_in_path' => 'a symbolic link, junction or mount point is part of the path (name the real path)',
        'hard_linked' => 'the file has more than one hard link, so moving one name would not remove the content',
        'not_a_regular_file' => 'the path is not a regular file',
        'destination_exists' => 'a file already exists at the original path',
        'quarantine_tampered' => 'the quarantined copy no longer matches its record',
        'parent_missing' => 'the original folder no longer exists',
        'inside_quarantine' => 'the path is inside the quarantine folder',
        'not_found' => 'the file was not found',
        'io_error' => 'the device could not read or write the file',
        'busy' => 'the agent was busy with another ClamAV job',
        'not_installed' => 'ClamAV is not installed on the device',
        'unsupported' => 'the agent does not support this request',
        'invalid_params' => 'the agent refused the request as malformed',
        'quarantine_unavailable' => 'the agent\'s quarantine folder is not available',
        'timed_out' => 'the device did not answer in time',
        'expired' => 'the device did not pick the job up in time',
        'cancelled' => 'the job was cancelled before it ran',
        'refused' => 'the agent refused to run the job',
        'failed' => 'the job failed without a reason',
        'action_mismatch' => 'the device answered a different request than the one made',
        'unrecognised' => 'the device sent an answer that could not be read',
    ];

    /**
     * The sentence for an outcome.
     *
     * @param ?int $links other hard links left, when known
     */
    public static function describe(string $outcome, string $reason, ?int $links): string
    {
        $why = self::reasonText($reason);

        return match ($outcome) {
            self::FILE_CHANGED => 'The file changed after the scan (its SHA-256 no longer matches the one recorded), so it was not quarantined. Scan again for a current finding.',
            self::QUARANTINE_FAILED => 'The file was not quarantined: ' . $why . '.',
            self::LINKS_REMAIN => 'The file was moved into quarantine, but ' . ($links === null ? 'other hard links' : $links . ' other hard ' . ($links === 1 ? 'link' : 'links'))
                . ' to the same content remain on the device, so the content is still reachable.',
            self::RESTORE_FAILED => 'The file was not restored (it is still held in quarantine): ' . $why . '.',
            self::DELETE_FAILED => 'The file was not deleted (it is still held in quarantine): ' . $why . '.',
            default => '',
        };
    }

    /** The reason as a phrase; an unknown code is quoted (it is `[a-z0-9_]` only), anything else reads as unrecognised. */
    public static function reasonText(string $reason): string
    {
        if (isset(self::REASONS[$reason])) {
            return self::REASONS[$reason];
        }

        return preg_match('/^[a-z0-9_]{1,40}$/D', $reason) === 1 ? 'the device reported "' . $reason . '"' : self::REASONS['unrecognised'];
    }

    /** Reason codes of {@see ClamAvService::canQuarantine()}. */
    public const BLOCK_NOT_CLAMAV = 'not_clamav_finding';
    public const BLOCK_UNLISTED = 'unlisted';
    public const BLOCK_UNREADABLE_ENTRY = 'unverified_entry';
    public const BLOCK_AGENT_UPDATE = 'agent_update_required';

    /** The sentence to show for a reason code of {@see ClamAvService::canQuarantine()} (fixed text, nothing from a device). */
    public static function blockText(string $code): string
    {
        return match ($code) {
            self::BLOCK_AGENT_UPDATE => "Update this computer's agent to use quarantine.",
            self::BLOCK_UNLISTED => 'That finding records detections that could not be listed; it names no file.',
            self::BLOCK_UNREADABLE_ENTRY => 'The scanner\'s output for that detection could not be read with certainty, so no file can be named. Scan again, or check the device.',
            self::BLOCK_NOT_CLAMAV => 'That finding is not a ClamAV finding of this device.',
            default => 'Quarantine is not possible for that finding.',
        };
    }

    /**
     * What a ClamAV finding stands for: `confirmed` (`ca:` AND the detail record says the agent proved the detection with a separate scan of exactly that file:
     * `$detail->verified`), `unverified` (`cu:`: the agent could not read the scanner's output for this entry with certainty; or any `ca:` finding without that record,
     * which includes everything stored before the proof existed and every finding of an older agent), `unlisted` (`cl:`, the device has detections the scan could not list;
     * the finding holds no file) or `''` (not a ClamAV finding). Without `$detail` a `ca:` finding reads `unverified`: "confirmed" needs a positive record
     * ({@see FindingDetailStore::read()}, or {@see ClamAvService::findingMark()} which reads it). Whether a quarantine can be offered is {@see ClamAvService::canQuarantine()}.
     */
    public static function markOf(SecurityFinding $f, ?FindingDetail $detail = null): string
    {
        if ($f->provider !== ClamAvProtocol::PROVIDER) {
            return '';
        }

        return match (substr($f->externalId, 0, 3)) {
            'ca:' => $detail !== null && $detail->verified && !$detail->unverified && !str_starts_with($f->title, ClamAvProtocol::UNVERIFIED_PREFIX) ? self::MARK_CONFIRMED : self::MARK_UNVERIFIED,
            'cu:' => self::MARK_UNVERIFIED,
            'cl:' => self::MARK_UNLISTED,
            default => '',
        };
    }
}
