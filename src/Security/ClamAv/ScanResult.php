<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv;

/**
 * The validated report of a `clamav_scan` job. Everything is cut and cleaned; counts the agent reports are taken as hints and never trusted past the
 * list they came with (the number of findings is the list's length at least).
 *
 * Two things an agent can say about how far the list can be trusted, both optional (an older agent sends neither):
 *  - `findings_ambiguous` on the scan: the scanner's output could not be read with certainty (a file name with a line break can make one detection look like
 *    several), so the list may be wrong and only the count is a hint. Anything but `false` is read as true.
 *  - `verified` on one finding (true only): the agent's proof that a separate scan of exactly that file confirmed it. A finding without it, and without `unverified`,
 *    is unproven ({@see unprovenFindings()}).
 *  - `unverified` on one finding: that entry may not be a real file or threat. Anything but `false` is read as true. It is kept and marked, never dropped and
 *    never treated as confirmed ({@see confirmedFindings()}, {@see unverifiedFindings()}).
 * A count that is present but not a whole number from 0 to 2,000,000,000 is treated like an unreadable report: it reads as 0 and flags the scan ambiguous.
 * A finding may carry the `sha256` the agent read from the file after the scan (64 lower-case hex; anything else is dropped).
 * {@see unlistedDetections()} says that the device has detections the list does not show; such a scan never reads as clean ({@see state()}).
 *
 * @api
 */
final class ScanResult
{
    /**
     * How the agent's second scan (the one that confirms the findings) went, as a fixed code a host can show; `''` when the agent did not say (an older agent, or
     * nothing to confirm). `complete`: every finding was confirmed; `partial`: some were not; `failed`: the second scan gave no usable answer, nothing is confirmed;
     * `time_ran_out`: no time was left for it, nothing is confirmed (raise the scan's `max_minutes`). Any other value is read as `''`.
     */
    public const VERIFICATION = ['complete', 'partial', 'failed', 'time_ran_out'];

    /** @param list<array{path:string,threat:string,unverified?:bool,verified?:bool,sha256?:string}> $findings */
    public function __construct(
        public readonly string $scanner,
        public readonly int $scannedFiles,
        public readonly int $infectedFiles,
        public readonly int $errorFiles,
        public readonly bool $truncated,
        public readonly array $findings,
        public readonly ?\DateTimeImmutable $startedAt,
        public readonly ?\DateTimeImmutable $endedAt,
        public readonly bool $findingsAmbiguous = false,
        public readonly string $verification = '',
        /** false: the scanner did not say how many files it looked at ({@see $scannedFiles} is 0 and means nothing); clamdscan never says it */
        public readonly bool $scannedReported = true,
    ) {
    }

    /** @return self|string the result, or an error code (`unreadable`, or the agent's `detail`) */
    public static function fromReport(mixed $raw): self|string
    {
        if (is_string($raw)) {
            $raw = json_decode($raw, true);
        }
        if (!is_array($raw) || array_is_list($raw)) {
            return 'unreadable';
        }
        if (($raw['ok'] ?? false) !== true) {
            return self::clean($raw['detail'] ?? '', 60) ?: 'scan_failed';
        }
        $list = $raw['findings'] ?? [];
        if (!is_array($list) || !array_is_list($list)) {
            return 'unreadable';
        }
        $findings = [];
        // The job service leaves this marker when it had to drop entries of an oversized report: the report is not complete.
        $dropped = array_key_exists('_redaction_dropped', $raw);
        $cut = false;
        $skipped = false;   // an entry that could not be read (no path, no threat, empty after cleaning): the scan cannot be called clean
        foreach ($list as $f) {
            if (count($findings) >= ClamAvProtocol::FINDINGS_MAX) {
                $cut = true;   // entries beyond the limit were not read

                break;
            }
            if (!is_array($f) || !is_string($f['path'] ?? null) || !is_string($f['threat'] ?? null)) {
                $skipped = true;

                continue;
            }
            $unverified = self::flag($f['unverified'] ?? null);
            $path = self::clean($f['path'], ClamAvProtocol::PATHS_MAX_CHARS, $unverified);
            $threat = self::clean($f['threat'], 120, $unverified);
            if ($path !== '' && $threat !== '') {
                $entry = ['path' => $path, 'threat' => $threat];
                if ($unverified) {
                    $entry['unverified'] = true;
                } elseif (($f['verified'] ?? null) === true) {
                    $entry['verified'] = true;   // the agent's proof: a separate scan of exactly this file confirmed the detection
                }
                $sum = is_string($f['sha256'] ?? null) ? strtolower($f['sha256']) : '';
                if (preg_match('/^[0-9a-f]{64}$/D', $sum) === 1) {
                    $entry['sha256'] = $sum;
                }
                $findings[] = $entry;
            } else {
                $skipped = true;
            }
        }
        // A count that is present but not a whole number from 0 to 2,000,000,000 (negative, huge, a string, a float) cannot be trusted: it reads as 0 and the scan is
        // flagged ambiguous, so it can never read as clean (the device then has "detections that could not be listed").
        $bad = false;
        $int = static function (mixed $v) use (&$bad): int {
            if ($v === null) {
                return 0;
            }
            if (is_int($v) && $v >= 0 && $v <= 2_000_000_000) {
                return $v;
            }
            $bad = true;

            return 0;
        };
        if ($cut && ($raw['infected_files'] ?? null) === null) {
            $bad = true;   // cut at the limit and no count to say how many there are: the scan cannot be called complete
        }
        $scanner = in_array($raw['scanner'] ?? null, ['clamscan', 'clamdscan'], true) ? (string) $raw['scanner'] : 'clamscan';
        $scanned = $int($raw['scanned_files'] ?? null);
        $infected = $int($raw['infected_files'] ?? null);
        $errors = $int($raw['error_files'] ?? null);

        $verification = is_string($raw['verification'] ?? null) && in_array($raw['verification'], self::VERIFICATION, true) ? $raw['verification'] : '';

        return new self($scanner, $scanned, max($infected, count($findings)), $errors, ($raw['truncated'] ?? false) === true, $findings, self::time($raw['started_at'] ?? null), self::time($raw['ended_at'] ?? null), self::flag($raw['findings_ambiguous'] ?? null) || $bad || $skipped || $dropped, $verification,
            // an agent from before it left the number out sends 0 for clamdscan
            isset($raw['scanned_files']) && !($scanner === 'clamdscan' && $scanned === 0));
    }

    /** `infected` when the scan counts a detection or says its list is ambiguous; `clean` only when neither. */
    public function state(): string
    {
        return $this->infectedFiles > 0 || $this->findingsAmbiguous ? 'infected' : 'clean';
    }

    /**
     * The findings the agent proves: `verified` is true (a separate scan of exactly that file confirmed it) and `unverified` is not set. An agent from before the
     * proof sends no `verified`, so none of its findings is confirmed.
     *
     * @return list<array{path:string,threat:string,unverified?:bool,verified?:bool,sha256?:string}>
     */
    public function confirmedFindings(): array
    {
        return array_values(array_filter($this->findings, static fn (array $f): bool => isset($f['verified']) && !isset($f['unverified'])));
    }

    /**
     * The findings that carry neither the agent's proof nor the flag `unverified` (every finding of an agent from before the proof): kept, shown as unverified;
     * a quarantine is allowed for them only when the agent announces `clamav:verified` (it checks the file again before it moves it).
     *
     * @return list<array{path:string,threat:string,unverified?:bool,verified?:bool,sha256?:string}>
     */
    public function unprovenFindings(): array
    {
        return array_values(array_filter($this->findings, static fn (array $f): bool => !isset($f['verified']) && !isset($f['unverified'])));
    }

    /**
     * The findings flagged `unverified`: kept, never to be shown as confirmed.
     *
     * @return list<array{path:string,threat:string,unverified?:bool,verified?:bool,sha256?:string}>
     */
    public function unverifiedFindings(): array
    {
        return array_values(array_filter($this->findings, static fn (array $f): bool => isset($f['unverified'])));
    }

    /** How many infected files the count holds beyond the list (0 when the list is complete). */
    public function unlistedCount(): int
    {
        return max(0, $this->infectedFiles - count($this->findings));
    }

    /** The device has detections this report does not list (more infected files than entries, or the scan is flagged ambiguous). */
    public function unlistedDetections(): bool
    {
        return $this->findingsAmbiguous || $this->unlistedCount() > 0;
    }

    /** Absent, null and false are false; any other value is true (a flag that cannot be read is never read as "no problem"). */
    private static function flag(mixed $v): bool
    {
        return $v !== null && $v !== false;
    }

    /** Control characters become a space; for an entry the agent could not verify the characters that reorder or hide text (bidirectional controls, zero width) go too. */
    private static function clean(mixed $v, int $max, bool $strict = false): string
    {
        $s = is_string($v) ? (string) preg_replace('/[\x00-\x1f\x7f]+/', ' ', $v) : '';
        if ($strict) {
            $s = (string) preg_replace('/[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2069}\x{FEFF}]/u', '', $s);
        }

        return trim(mb_substr($s, 0, $max));
    }

    private static function time(mixed $v): ?\DateTimeImmutable
    {
        if (!is_string($v) || preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/D', $v) !== 1) {
            return null;
        }
        try {
            return new \DateTimeImmutable($v);
        } catch (\Exception) {
            return null;
        }
    }
}
