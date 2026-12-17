<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv;

/**
 * The validated report of a `clamav_scan` job. Everything is cut and cleaned; counts the agent reports are taken as hints and never trusted past the
 * list they came with (the number of findings is the list's length at least).
 *
 * @api
 */
final class ScanResult
{
    /** @param list<array{path:string,threat:string}> $findings */
    public function __construct(
        public readonly string $scanner,
        public readonly int $scannedFiles,
        public readonly int $infectedFiles,
        public readonly int $errorFiles,
        public readonly bool $truncated,
        public readonly array $findings,
        public readonly ?\DateTimeImmutable $startedAt,
        public readonly ?\DateTimeImmutable $endedAt,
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
            $path = self::clean($f['path'], ClamAvProtocol::PATHS_MAX_CHARS);
            $threat = self::clean($f['threat'], 120);
            if ($path !== '' && $threat !== '') {
                $findings[] = ['path' => $path, 'threat' => $threat];
            }
        }
        $int = static fn (mixed $v): int => is_int($v) && $v >= 0 && $v <= 2_000_000_000 ? $v : 0;
        $scanner = in_array($raw['scanner'] ?? null, ['clamscan', 'clamdscan'], true) ? (string) $raw['scanner'] : 'clamscan';

        return new self($scanner, $int($raw['scanned_files'] ?? 0), max($int($raw['infected_files'] ?? 0), count($findings)), $int($raw['error_files'] ?? 0), ($raw['truncated'] ?? false) === true, $findings, self::time($raw['started_at'] ?? null), self::time($raw['ended_at'] ?? null));
    }

    public function state(): string
    {
        return $this->infectedFiles > 0 ? 'infected' : 'clean';
    }

    private static function clean(mixed $v, int $max): string
    {
        $s = is_string($v) ? (string) preg_replace('/[\x00-\x1f\x7f]+/', ' ', $v) : '';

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
