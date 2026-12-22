<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv;

use RivetCore\Rmm\Job\JobType;
use RivetCore\Rmm\Job\JobTypeRegistry;
use RivetCore\Security\SecurityAbility;

/**
 * The ClamAV job types and their STRICT parameter allow-lists, in the signed job contract of the Rmm module (no shell, no free-form command: the agent
 * starts only clamscan/clamdscan/freshclam from a fixed list of arguments). Registering is opt-in: {@see register()} is called by the host when the
 * `clamav` switch is on, so a server with it off has exactly the job types it had before.
 *
 * `clamav_quarantine` takes an optional `sha256` (the hash recorded when a scan reported the file; the agent moves the file only if it still has that hash).
 * Job parameters are flat scalars, so a list of paths travels as ONE string with a path per line (a path never holds a line break).
 *
 * @api
 */
final class ClamAvJobTypes
{
    public static function register(JobTypeRegistry $r): void
    {
        $both = ['windows', 'linux'];
        $r->register(new JobType(ClamAvProtocol::JOB_STATUS, SecurityAbility::VIEW, false, $both, false, self::status(...), 120, true, ClamAvProtocol::CAP_STATUS));
        $r->register(new JobType(ClamAvProtocol::JOB_SCAN, SecurityAbility::MANAGE, false, $both, false, self::scan(...), 3600, true, ClamAvProtocol::CAP_SCAN));
        // destructive: moves or deletes files, so it is offered at most once and never re-sent after a lost acknowledgement.
        $r->register(new JobType(ClamAvProtocol::JOB_QUARANTINE, SecurityAbility::MANAGE, true, $both, false, self::quarantine(...), 300, true, ClamAvProtocol::CAP_QUARANTINE));
    }

    /**
     * @param array<array-key,mixed> $p
     * @return array{0:array<string,mixed>,1:?string}
     */
    public static function status(array $p): array
    {
        return $p === [] ? [[], null] : [$p, 'clamav_status takes no parameters.'];
    }

    /**
     * @param array<array-key,mixed> $p
     * @return array{0:array<string,mixed>,1:?string}
     */
    public static function scan(array $p): array
    {
        if (array_diff(array_keys($p), ['paths', 'recursive', 'max_findings', 'max_minutes']) !== []) {
            return [$p, 'Only paths, recursive, max_findings and max_minutes are accepted.'];
        }
        $paths = $p['paths'] ?? null;
        if (!is_string($paths) || $paths === '' || strlen($paths) > ClamAvProtocol::PATHS_MAX_CHARS) {
            return [$p, 'paths must be one path per line, at most ' . ClamAvProtocol::PATHS_MAX_CHARS . ' characters in all.'];
        }
        $list = explode("\n", $paths);
        if (count($list) > ClamAvProtocol::PATHS_MAX || count(array_unique($list)) !== count($list)) {
            return [$p, 'paths holds at most ' . ClamAvProtocol::PATHS_MAX . ' different paths.'];
        }
        foreach ($list as $path) {
            if (!ClamAvProtocol::isCleanAbsolutePath($path)) {
                return [$p, 'Every path must be absolute and clean (no ., .. or doubled separators).'];
            }
        }
        $rec = $p['recursive'] ?? true;
        if (!is_bool($rec)) {
            return [$p, 'recursive must be true or false.'];
        }
        $max = $p['max_findings'] ?? ClamAvProtocol::FINDINGS_DEFAULT;
        if (!is_int($max) || $max < 1 || $max > ClamAvProtocol::FINDINGS_MAX) {
            return [$p, 'max_findings must be 1 to ' . ClamAvProtocol::FINDINGS_MAX . '.'];
        }
        $mins = $p['max_minutes'] ?? ClamAvProtocol::MINUTES_DEFAULT;
        if (!is_int($mins) || $mins < 1 || $mins > ClamAvProtocol::MINUTES_MAX) {
            return [$p, 'max_minutes must be 1 to ' . ClamAvProtocol::MINUTES_MAX . '.'];
        }

        return [['paths' => $paths, 'recursive' => $rec, 'max_findings' => $max, 'max_minutes' => $mins], null];
    }

    /**
     * There is no destination parameter: a file is restored only to where it came from.
     *
     * @param array<array-key,mixed> $p
     * @return array{0:array<string,mixed>,1:?string}
     */
    public static function quarantine(array $p): array
    {
        if (array_diff(array_keys($p), ['action', 'path', 'id', 'threat', 'sha256']) !== []) {
            return [$p, 'Only action, path, id, threat and sha256 are accepted.'];
        }
        $a = $p['action'] ?? null;
        if (!is_string($a) || !in_array($a, ClamAvProtocol::ACTIONS, true)) {
            return [$p, 'action must be quarantine, restore, delete or list.'];
        }
        $path = $p['path'] ?? null;
        $id = $p['id'] ?? null;
        $threat = $p['threat'] ?? null;
        $sha = $p['sha256'] ?? null;
        if ($a === 'quarantine') {
            if (!is_string($path) || !ClamAvProtocol::isCleanAbsolutePath($path) || $id !== null || ($threat !== null && (!is_string($threat) || strlen($threat) > 120 || preg_match('/[\x00-\x1f\x7f]/', $threat) === 1))) {
                return [$p, 'quarantine needs one absolute clean path and optionally a threat name.'];
            }
            if ($sha !== null && (!is_string($sha) || preg_match(ClamAvProtocol::SHA256_RE, $sha) !== 1)) {
                return [$p, 'sha256 must be 64 lower-case hex characters.'];
            }

            return [array_filter(['action' => $a, 'path' => $path, 'threat' => $threat, 'sha256' => $sha], static fn ($v): bool => $v !== null), null];
        }
        if ($a === 'restore' || $a === 'delete') {
            if (!is_string($id) || preg_match(ClamAvProtocol::ITEM_ID_RE, $id) !== 1 || $path !== null || $threat !== null || $sha !== null) {
                return [$p, $a . ' needs only the 32 character item id.'];
            }

            return [['action' => $a, 'id' => $id], null];
        }
        if ($path !== null || $id !== null || $threat !== null || $sha !== null) {
            return [$p, 'list takes no other parameter.'];
        }

        return [['action' => 'list'], null];
    }
}
