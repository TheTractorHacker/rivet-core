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
 *  - `unverified` on one finding: that entry may not be a real file or threat. Anything but `false` is read as true. It is kept and marked, never dropped and
 *    never treated as confirmed ({@see confirmedFindings()}, {@see unverifiedFindings()}).
 * A finding may carry the `sha256` the agent read from the file after the scan (64 lower-case hex; anything else is dropped).
 * {@see unlistedDetections()} says that the device has detections the list does not show; such a scan never reads as clean ({@see state()}).
 *
 * @api
 */
final class ScanResult
{
    /** @param list<array{path:string,threat:string,unverified?:bool,sha256?:string}> $findings */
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
        foreach ($list as $f) {
            if (count($findings) >= ClamAvProtocol::FINDINGS_MAX) {
                break;
            }
            if (!is_array($f) || !is_string($f['path'] ?? null) || !is_string($f['threat'] ?? null)) {
                continue;
            }
            $unverified = self::flag($f['unverified'] ?? null);
            $path = self::clean($f['path'], ClamAvProtocol::PATHS_MAX_CHARS, $unverified);
            $threat = self::clean($f['threat'], 120, $unverified);
            if ($path !== '' && $threat !== '') {
                $entry = ['path' => $path, 'threat' => $threat];
                if ($unverified) {
                    $entry['unverified'] = true;
                }
                $sum = is_string($f['sha256'] ?? null) ? strtolower($f['sha256']) : '';
                if (preg_match('/^[0-9a-f]{64}$/D', $sum) === 1) {
                    $entry['sha256'] = $sum;
                }
                $findings[] = $entry;
            }
        }
        $int = static fn (mixed $v): int => is_int($v) && $v >= 0 && $v <= 2_000_000_000 ? $v : 0;
        $scanner = in_array($raw['scanner'] ?? null, ['clamscan', 'clamdscan'], true) ? (string) $raw['scanner'] : 'clamscan';

        return new self($scanner, $int($raw['scanned_files'] ?? 0), max($int($raw['infected_files'] ?? 0), count($findings)), $int($raw['error_files'] ?? 0), ($raw['truncated'] ?? false) === true, $findings, self::time($raw['started_at'] ?? null), self::time($raw['ended_at'] ?? null), self::flag($raw['findings_ambiguous'] ?? null));
    }

    /** `infected` when the scan counts a detection or says its list is ambiguous; `clean` only when neither. */
    public function state(): string
    {
        return $this->infectedFiles > 0 || $this->findingsAmbiguous ? 'infected' : 'clean';
    }

    /**
     * The findings the agent stands behind (not flagged `unverified`).
     *
     * @return list<array{path:string,threat:string,unverified?:bool,sha256?:string}>
     */
    public function confirmedFindings(): array
    {
        return array_values(array_filter($this->findings, static fn (array $f): bool => !isset($f['unverified'])));
    }

    /**
     * The findings flagged `unverified`: kept, never to be shown as confirmed.
     *
     * @return list<array{path:string,threat:string,unverified?:bool,sha256?:string}>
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
