<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

use RivetCore\Rmm\Job\JobType;
use RivetCore\Rmm\Job\JobTypeRegistry;
use RivetCore\Security\ClamAv\ClamAvConfig;
use RivetCore\Security\SecurityAbility;

/**
 * The agent side of a configuration deployment, as the signed job contract of the Rmm module sees it: the job types `sec_config_apply` (write one managed file
 * and restart its service, with backup and rollback) and `sec_config_hash` (report the effective hash for drift), their STRICT parameter lists, the builders of
 * those parameters, and the parser of what the agent reports back.
 *
 * Gated by the `config_management` switch: {@see register()} adds the two types only when the gate is open, so with it off the registry is exactly what it was. The
 * agent (`endpoint-agent/internal/secconfig`) enforces the same limits again; it never trusts the server for syntax.
 *
 * Job parameters are flat scalars of at most 1024 bytes, so the file body (small, printable ASCII) travels as up to twelve chunks `body_01`..`body_12`. The wire
 * names are at most 20 characters (the registry's limit), which is why they are `sec_config_*` and not `security_config_*`.
 *
 * @api
 */
final class ConfigAgentJobs
{
    public const JOB_APPLY = 'sec_config_apply';
    public const JOB_HASH = 'sec_config_hash';
    public const JOB_TYPES = [self::JOB_APPLY, self::JOB_HASH];
    public const CAP_APPLY = 'securitycfg:apply';
    public const CAP_HASH = 'securitycfg:hash';
    /** Announced by an agent that keeps the privilege-dropping directive of the file it replaces (see {@see PRESERVE}); a Linux file is not sent to one that did not. */
    public const CAP_PRESERVE = 'securitycfg:preserve';

    /**
     * The directives a managed file must not lose when it replaces the one on the device, per file (Linux only; Windows has none): the account the daemon drops
     * to. Core never writes them (the closed list of settings refuses them) and can not read them off the device, so the agent copies these lines from the old
     * file into the new one (job parameter `preserve`, see docs/modules/config-management.md).
     */
    public const PRESERVE = ['clamd.conf' => 'User', 'freshclam.conf' => 'DatabaseOwner'];

    public const CHUNK_BYTES = 1024;
    public const MAX_CHUNKS = 12;
    public const MAX_BODY_BYTES = self::CHUNK_BYTES * self::MAX_CHUNKS;

    /** The closed list of files the agent will touch, per provider. Wazuh's ossec.conf is deliberately not on it. */
    public const FILES = ['clamav' => ['clamd.conf', 'freshclam.conf']];
    public const OSES = ['linux', 'windows'];

    /** What the agent can report, in the order a deployment passes them. */
    public const STATES = ['downloading', 'validating', 'applying', 'verifying', 'successful', 'failed', 'rolled_back'];

    /** SHA-256 of nothing: what a missing file reports, so it never equals a revision's hash. */
    public const ABSENT_HASH = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

    /** Registers the two job types when the `config_management` switch is on. Returns whether it did. */
    public static function register(JobTypeRegistry $r, ConfigGate $gate): bool
    {
        if (!$gate->isOn()) {
            return false;
        }
        $both = ['windows', 'linux'];
        // destructive: it rewrites a configuration file and restarts a service, so it is offered at most once and never re-sent after a lost acknowledgement.
        $r->register(new JobType(self::JOB_APPLY, SecurityAbility::CONFIG_DEPLOY, true, $both, false, self::apply(...), 900, true, self::CAP_APPLY));
        $r->register(new JobType(self::JOB_HASH, SecurityAbility::VIEW, false, $both, false, self::hash(...), 60, true, self::CAP_HASH));

        return true;
    }

    public static function isConfigJob(string $type): bool
    {
        return in_array($type, self::JOB_TYPES, true);
    }

    // ------------------------------------------------------------------ parameters

    /**
     * @param array<array-key,mixed> $p
     * @return array{0:array<string,mixed>,1:?string}
     */
    public static function apply(array $p): array
    {
        $fixed = ['provider', 'file', 'os', 'revision', 'sha256', 'size', 'preserve'];
        $bad = static fn (string $why): array => [$p, $why];
        $err = self::target($p);
        if ($err !== null) {
            return $bad($err);
        }
        foreach (['revision', 'sha256'] as $k) {
            if (!is_string($p[$k] ?? null) || preg_match('/^[0-9a-f]{64}$/D', $p[$k]) !== 1) {
                return $bad($k . ' must be 64 lower-case hex characters.');
            }
        }
        if (array_key_exists('preserve', $p) && $p['preserve'] !== self::preserveFor((string) $p['provider'], (string) $p['file'], (string) $p['os'])) {
            return $bad('preserve must be ' . (self::preserveFor((string) $p['provider'], (string) $p['file'], (string) $p['os']) ?? 'absent (this file has nothing to keep)') . '.');
        }
        $size = $p['size'] ?? null;
        if (!is_int($size) || $size < 1 || $size > self::MAX_BODY_BYTES) {
            return $bad('size must be 1 to ' . self::MAX_BODY_BYTES . '.');
        }
        $body = '';
        $n = 0;
        for ($i = 1; $i <= self::MAX_CHUNKS; $i++) {
            $c = $p[self::chunkKey($i)] ?? null;
            if ($c === null) {
                break;
            }
            $n++;
            if (!is_string($c) || $c === '' || strlen($c) > self::CHUNK_BYTES) {
                return $bad('Every body chunk must be a non-empty string of at most ' . self::CHUNK_BYTES . ' bytes.');
            }
            $body .= $c;
            if (strlen($c) < self::CHUNK_BYTES) {
                break;
            }
        }
        if ($n === 0 || strlen($body) !== $size || array_diff(array_keys($p), $fixed, array_map(self::chunkKey(...), range(1, $n))) !== []) {
            return $bad('The body chunks must be consecutive, add up to size, and nothing else may be passed.');
        }
        if (!self::printable($body)) {
            return $bad('The body may hold only printable ASCII, tab and line breaks.');
        }
        if (!hash_equals($p['sha256'], hash('sha256', $body))) {
            return $bad('sha256 is not the hash of the body.');
        }

        return [$p, null];
    }

    /**
     * @param array<array-key,mixed> $p
     * @return array{0:array<string,mixed>,1:?string}
     */
    public static function hash(array $p): array
    {
        if (array_diff(array_keys($p), ['provider', 'file', 'os']) !== []) {
            return [$p, 'Only provider, file and os are accepted.'];
        }
        $err = self::target($p);

        return $err === null ? [$p, null] : [$p, $err];
    }

    /** @param array<array-key,mixed> $p */
    private static function target(array $p): ?string
    {
        $prov = $p['provider'] ?? null;
        $file = $p['file'] ?? null;
        $os = $p['os'] ?? null;
        if (!is_string($prov) || !isset(self::FILES[$prov])) {
            return 'provider must be one the agent can configure (clamav).';
        }
        if (!is_string($file) || !in_array($file, self::FILES[$prov], true)) {
            return 'file must be one of ' . implode(', ', self::FILES[$prov]) . '.';
        }
        if (!is_string($os) || !in_array($os, self::OSES, true)) {
            return 'os must be linux or windows.';
        }

        return null;
    }

    private static function chunkKey(int $i): string
    {
        return sprintf('body_%02d', $i);
    }

    private static function printable(string $s): bool
    {
        return preg_match('/^[\t\r\n\x20-\x7e]+$/D', $s) === 1;
    }

    // ------------------------------------------------------------------ builders

    /**
     * The parameters of one `sec_config_apply` job: one managed file of one revision.
     *
     * @return array<string,scalar>
     */
    public static function applyParams(string $provider, string $file, string $os, string $revisionHash, string $body, ?string $preserve = null): array
    {
        $p = ['provider' => $provider, 'file' => $file, 'os' => $os, 'revision' => strtolower($revisionHash), 'sha256' => hash('sha256', $body), 'size' => strlen($body)];
        if ($preserve !== null) {
            $p['preserve'] = $preserve;
        }
        foreach (str_split($body, self::CHUNK_BYTES) as $i => $chunk) {
            $p[self::chunkKey($i + 1)] = $chunk;
        }
        [, $err] = self::apply($p);
        if ($err !== null) {
            throw new \InvalidArgumentException($err);
        }

        return $p;
    }

    /**
     * The `sec_config_apply` parameters for a ClamAV revision: the file is rendered by the ClamAV adapter (which refuses anything outside its list).
     *
     * A file with no setting in the revision is refused (never rendered as a header alone). With `$keepPrivilegeDrop` the parameters ask the agent to keep the
     * file's privilege-dropping directive ({@see PRESERVE}; nothing on Windows).
     *
     * @param array<string,mixed> $config the revision's decoded JSON body
     * @return array<string,scalar>
     */
    public static function clamAvApplyParams(string $revisionHash, array $config, string $file, string $os, bool $keepPrivilegeDrop = false): array
    {
        $name = preg_replace('/\.conf$/D', '', $file) ?? '';
        if (!in_array($name, ClamAvConfig::filesWithSettings($config, $os), true)) {
            throw new \InvalidArgumentException("The revision has no settings for $file; it is not sent.");
        }
        // A secret (the freshclam proxy password) is rendered as a mask and the agent refuses the key: deploying it would fail or write the mask.
        foreach (ClamAvConfig::schema() as $key => $f) {
            if (($f['secret'] ?? false) === true && array_key_exists($key, $config)) {
                throw new \InvalidArgumentException("'$key' is a secret and cannot be deployed by the agent; remove it from the revision.");
            }
        }

        return self::applyParams('clamav', $file, $os, $revisionHash, ClamAvConfig::render($name, $config, $os), $keepPrivilegeDrop ? self::preserveFor('clamav', $file, $os) : null);
    }

    /**
     * The files of a provider a revision has settings for (the only ones sent to a device or asked for a hash). Empty for a provider the agent can not configure.
     *
     * @param array<string,mixed> $config
     * @return list<string>
     */
    public static function managedFiles(string $provider, array $config, string $os = 'linux'): array
    {
        if ($provider !== 'clamav') {
            return [];
        }

        return array_map(static fn (string $f): string => $f . '.conf', ClamAvConfig::filesWithSettings($config, $os));
    }

    /** The `preserve` value of a file on a device, or null when it has nothing to keep (Windows, an unknown file). */
    public static function preserveFor(string $provider, string $file, string $os): ?string
    {
        return $provider === 'clamav' && $os === 'linux' ? (self::PRESERVE[$file] ?? null) : null;
    }

    /** @return array<string,scalar> */
    public static function hashParams(string $provider, string $file, string $os): array
    {
        $p = ['provider' => $provider, 'file' => $file, 'os' => $os];
        [, $err] = self::hash($p);
        if ($err !== null) {
            throw new \InvalidArgumentException($err);
        }

        return $p;
    }

    // ------------------------------------------------------------------ reports

    /**
     * Reads the output of a finished `sec_config_apply` or `sec_config_hash` job. Unknown members are dropped, every value is type checked and clipped.
     *
     * @return array{ok:bool,file:string,states:list<string>,effective_hash:string,restored_hash:string,present:bool,healthy:bool,rolled_back:bool,detail:string}
     * @throws \InvalidArgumentException when it is not a report of this contract
     */
    public static function parseReport(string $output): array
    {
        $d = json_decode($output, true);
        if (!is_array($d) || ($d['v'] ?? null) !== 1 || !is_bool($d['ok'] ?? null)) {
            throw new \InvalidArgumentException('Not an agent configuration report.');
        }
        $hex = static fn (mixed $v): string => is_string($v) && preg_match('/^[0-9a-f]{64}$/D', $v) === 1 ? $v : '';
        $states = [];
        foreach (is_array($d['states'] ?? null) ? $d['states'] : [] as $s) {
            if (is_string($s) && in_array($s, self::STATES, true)) {
                $states[] = $s;
            }
        }
        $detail = is_string($d['detail'] ?? null) ? (string) preg_replace('/[\x00-\x1f\x7f]/', ' ', substr($d['detail'], 0, 120)) : '';
        $file = is_string($d['file'] ?? null) ? $d['file'] : '';

        return [
            'ok' => $d['ok'],
            'file' => in_array($file, array_merge(...array_values(self::FILES)), true) ? $file : '',
            'states' => $states,
            'effective_hash' => $hex($d['effective_hash'] ?? null),
            'restored_hash' => $hex($d['restored_hash'] ?? null),
            'present' => ($d['present'] ?? false) === true,
            'healthy' => ($d['healthy'] ?? false) === true,
            'rolled_back' => ($d['rolled_back'] ?? false) === true,
            'detail' => $detail,
        ];
    }

    /**
     * The one hash that stands for a revision on a device whose revision has several files: the baseline when EVERY file reports it, otherwise the first
     * different hash a file reported (a missing or unreadable file reports {@see ABSENT_HASH}). Never invents a value that could match a revision.
     *
     * @param list<array{ok:bool,effective_hash:string,present:bool}> $reports parsed reports, one per file
     */
    public static function effectiveHash(array $reports, string $baseline): string
    {
        $other = null;
        foreach ($reports as $r) {
            $h = $r['ok'] && $r['present'] && $r['effective_hash'] !== '' ? $r['effective_hash'] : self::ABSENT_HASH;
            if (!hash_equals($baseline, $h)) {
                $other ??= $h;
            }
        }

        return $other ?? $baseline;
    }
}
