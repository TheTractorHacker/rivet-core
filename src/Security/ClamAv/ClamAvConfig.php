<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv;

/**
 * Adapter for `clamd.conf` and `freshclam.conf` (#210): a closed list of settings Rivet manages, validation, a deterministic renderer and a tolerant parser
 * for what is on a device. Anything not on the list is refused (never passed through), so a profile cannot smuggle in `Include`, `User`, a TCP listener or
 * a hook command (`VirusEvent`, `OnUpdateExecute`, ...: those run programs). Real-time (on-access) scanning is not offered: this is not an EDR.
 *
 * A configuration is a flat map named `<file>.<Setting>` (`clamd.MaxThreads`, `freshclam.Checks`). Booleans are PHP bools, repeatable settings are lists.
 * The proxy password is the one secret: it is rendered as a mask and never written into a preview.
 *
 * @api
 */
final class ClamAvConfig
{
    public const FILES = ['clamd', 'freshclam'];
    public const SECRET_MASK = '********';

    private const SIZE_RE = '/^[0-9]{1,10}[KkMmGg]?$/D';
    private const HOST_RE = '/^[A-Za-z0-9]([A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?$/D';

    /** @return array<string,array{file:string,name:string,type:string,label:string,secret:bool,min?:int,max?:int,list?:bool}> */
    private static function table(): array
    {
        /** @var list<array{0:string,1:string,2:string,3:string,4?:int,5?:int,6?:bool}> $rows */
        $rows = [
            ['clamd', 'LogFile', 'path', 'Log file'],
            ['clamd', 'LogTime', 'bool', 'Timestamp every log line'],
            ['clamd', 'LocalSocket', 'path', 'Local socket the scanner client uses'],
            ['clamd', 'MaxThreads', 'int', 'Scan threads', 1, 256],
            ['clamd', 'MaxDirectoryRecursion', 'int', 'Directory depth', 1, 100],
            ['clamd', 'FollowDirectorySymlinks', 'bool', 'Follow directory symbolic links'],
            ['clamd', 'FollowFileSymlinks', 'bool', 'Follow file symbolic links'],
            ['clamd', 'ScanPE', 'bool', 'Scan Windows executables'],
            ['clamd', 'ScanELF', 'bool', 'Scan Linux executables'],
            ['clamd', 'ScanOLE2', 'bool', 'Scan Office documents'],
            ['clamd', 'ScanPDF', 'bool', 'Scan PDF files'],
            ['clamd', 'ScanHTML', 'bool', 'Scan HTML'],
            ['clamd', 'ScanArchive', 'bool', 'Scan archives'],
            ['clamd', 'MaxFileSize', 'size', 'Largest file scanned'],
            ['clamd', 'MaxScanSize', 'size', 'Most data scanned per file'],
            ['clamd', 'StreamMaxLength', 'size', 'Largest stream accepted'],
            ['clamd', 'ExcludePath', 'regex', 'Paths not scanned (regular expression)', 0, 0, true],
            ['freshclam', 'DatabaseMirror', 'host', 'Signature mirror', 0, 0, true],
            ['freshclam', 'PrivateMirror', 'host', 'Private signature mirror', 0, 0, true],
            ['freshclam', 'Checks', 'int', 'Signature checks per day', 0, 50],
            ['freshclam', 'DatabaseDirectory', 'path', 'Signature directory'],
            ['freshclam', 'UpdateLogFile', 'path', 'Update log file'],
            ['freshclam', 'LogTime', 'bool', 'Timestamp every log line'],
            ['freshclam', 'NotifyClamd', 'path', 'clamd.conf to notify after an update'],
            ['freshclam', 'HTTPProxyServer', 'host', 'HTTP proxy host'],
            ['freshclam', 'HTTPProxyPort', 'int', 'HTTP proxy port', 1, 65535],
            ['freshclam', 'HTTPProxyUsername', 'token', 'HTTP proxy user'],
            ['freshclam', 'HTTPProxyPassword', 'secret', 'HTTP proxy password'],
        ];
        $out = [];
        foreach ($rows as $r) {
            $row = ['file' => $r[0], 'name' => $r[1], 'type' => $r[2], 'label' => $r[3], 'secret' => $r[2] === 'secret'];
            $min = $r[4] ?? 0;
            $max = $r[5] ?? 0;
            if ($max > 0) {
                $row['min'] = $min;
                $row['max'] = $max;
            }
            if (($r[6] ?? false) === true) {
                $row['list'] = true;
            }
            $out[$r[0] . '.' . $r[1]] = $row;
        }

        return $out;
    }

    /**
     * The provider's `configSchema()`: field name to type, required, secret and label.
     *
     * @return array<string,array<string,mixed>>
     */
    public static function schema(): array
    {
        $out = [];
        foreach (self::table() as $key => $f) {
            $type = match (true) {
                isset($f['list']) => 'list',
                $f['type'] === 'bool' => 'bool',
                $f['type'] === 'int' => 'int',
                default => 'string',
            };
            $out[$key] = ['type' => $type, 'required' => false, 'secret' => $f['secret'], 'label' => $f['label']] + (isset($f['min']) ? ['min' => $f['min'], 'max' => $f['max']] : []);
        }

        return $out;
    }

    /**
     * @param array<string,mixed> $config
     * @return list<string> the problems (empty: valid)
     */
    public static function validate(array $config): array
    {
        $table = self::table();
        $problems = [];
        foreach ($config as $key => $value) {
            $f = $table[$key] ?? null;
            if ($f === null) {
                $problems[] = "'$key' is not a setting Rivet manages.";
                continue;
            }
            $values = isset($f['list']) ? $value : [$value];
            if (!is_array($values) || ($values !== [] && !array_is_list($values)) || count($values) > 50) {
                $problems[] = "'$key' must be a list of at most 50 values.";
                continue;
            }
            foreach ($values as $v) {
                $err = self::checkValue($f, $v);
                if ($err !== null) {
                    $problems[] = "'$key' $err";
                    break;
                }
            }
        }
        sort($problems);

        return $problems;
    }

    /** @param array{type:string,min?:int,max?:int} $f */
    private static function checkValue(array $f, mixed $v): ?string
    {
        if (is_string($v) && preg_match('/[\x00-\x1f\x7f]/', $v) === 1) {
            return 'must be a single line.';
        }

        return match ($f['type']) {
            'bool' => is_bool($v) ? null : 'must be true or false.',
            'int' => is_int($v) && $v >= ($f['min'] ?? 0) && $v <= ($f['max'] ?? 0) ? null : 'must be a whole number from ' . ($f['min'] ?? 0) . ' to ' . ($f['max'] ?? 0) . '.',
            'size' => is_string($v) && preg_match(self::SIZE_RE, $v) === 1 ? null : 'must be a size such as 100M.',
            'path' => is_string($v) && ClamAvProtocol::isCleanAbsolutePath($v) ? null : 'must be an absolute, clean path.',
            'host' => is_string($v) && preg_match(self::HOST_RE, $v) === 1 ? null : 'must be a host name (optionally :port).',
            'token' => is_string($v) && preg_match('/^[A-Za-z0-9._@\\\\-]{1,64}$/D', $v) === 1 ? null : 'must be 1 to 64 letters, digits or . _ @ -.',
            'regex' => is_string($v) && $v !== '' && strlen($v) <= 300 ? null : 'must be a non-empty regular expression of at most 300 characters.',
            'secret' => is_string($v) && $v !== '' && strlen($v) <= 200 ? null : 'must be a non-empty string.',
            default => 'has an unknown type.',
        };
    }

    /**
     * The files of `$config` that render at least one setting line on `$os`, in the order of {@see FILES}. Only these are sent to a device: a file with no
     * line (no key, an empty list, or only keys the OS leaves out) would be a header alone and replace what the device has with nothing. The configuration is
     * not validated here ({@see validate()}).
     *
     * @param array<string,mixed> $config
     * @return list<string> `clamd`, `freshclam`
     */
    public static function filesWithSettings(array $config, string $os = 'linux'): array
    {
        $out = [];
        foreach (self::FILES as $file) {
            if (self::settingLines($file, $config, $os) !== []) {
                $out[] = $file;
            }
        }

        return $out;
    }

    /**
     * The setting lines of one file (no header), in the fixed order.
     *
     * @param array<string,mixed> $config
     * @return list<string>
     */
    private static function settingLines(string $file, array $config, string $os): array
    {
        $lines = [];
        foreach (self::table() as $key => $f) {
            if ($f['file'] !== $file || !array_key_exists($key, $config)) {
                continue;
            }
            if ($f['name'] === 'LocalSocket' && $os === 'windows') {
                continue;   // not supported by the Windows build
            }
            foreach (isset($f['list']) ? (array) $config[$key] : [$config[$key]] as $v) {
                $lines[] = $f['name'] . ' ' . match (true) {
                    is_bool($v) => $v ? 'yes' : 'no',
                    $f['type'] === 'secret' => self::SECRET_MASK,
                    default => (string) $v,
                };
            }
        }

        return $lines;
    }

    /**
     * The text of one file for a validated configuration: a header, then the settings in a fixed order (so equal configurations render equal text).
     * A secret is shown as {@see SECRET_MASK}. An invalid configuration is refused.
     *
     * @param array<string,mixed> $config
     */
    public static function render(string $file, array $config, string $os = 'linux'): string
    {
        if (!in_array($file, self::FILES, true)) {
            throw new \InvalidArgumentException('Unknown file.');
        }
        $problems = self::validate($config);
        if ($problems !== []) {
            throw new \InvalidArgumentException(implode(' ', $problems));
        }
        $lines = ["# {$file}.conf, managed by Rivet. Changes made here by hand are replaced at the next deployment.", ...self::settingLines($file, $config, $os)];

        return implode($os === 'windows' ? "\r\n" : "\n", $lines) . ($os === 'windows' ? "\r\n" : "\n");
    }

    /**
     * Reads a conf file as found on a device. Comments and blank lines are skipped; a setting on the list is returned typed, anything else is only
     * named in `unknown` (its value is dropped: it may be a path or a secret we do not manage). Never throws.
     *
     * @return array{known:array<string,mixed>,unknown:list<string>}
     */
    public static function parse(string $file, string $text): array
    {
        $table = self::table();
        $known = [];
        $unknown = [];
        foreach (preg_split('/\r\n|\n|\r/', $text) ?: [] as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            $parts = preg_split('/\s+/', $line, 2) ?: [];
            $name = $parts[0];
            $raw = trim($parts[1] ?? '');
            $f = $table[$file . '.' . $name] ?? null;
            if ($f === null) {
                $unknown[$name] = true;
                continue;
            }
            $v = match ($f['type']) {
                'bool' => match (strtolower($raw)) {
                    'yes', 'true', '1' => true,
                    'no', 'false', '0' => false,
                    default => null,
                },
                'int' => preg_match('/^\d{1,9}$/D', $raw) === 1 ? (int) $raw : null,
                default => $raw !== '' ? $raw : null,
            };
            if ($v === null || ($f['type'] === 'secret')) {
                continue;   // an unreadable value is skipped; a secret read from a device is never carried
            }
            if (isset($f['list'])) {
                $known[$file . '.' . $name][] = $v;
            } else {
                $known[$file . '.' . $name] = $v;
            }
        }
        ksort($known);
        $names = array_keys($unknown);
        sort($names);

        return ['known' => $known, 'unknown' => $names];
    }
}
