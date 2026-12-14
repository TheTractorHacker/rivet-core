<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln\Feed;

use RivetCore\Rmm\Vuln\VulnStore;

/**
 * The offline feed bundle: a zip with a `manifest.json` (format, creation time, one SHA-256 per part) and the parts (`osv-N.zip`, `kev.json`). Made on a connected
 * host by {@see export()}, loaded on an air-gapped install by {@see import()}, which verifies every hash and size and feeds the parts through the same
 * {@see FeedLoader} as the online sync. An Ed25519 signature over the manifest is optional: a bundle with no signature is refused unless the caller passes
 * `$allowUnsigned`, and a bundle whose signature does not verify against a trusted key is always refused.
 *
 * @api
 */
final class FeedBundle
{
    public const FORMAT = 1;
    private const MAX_PARTS = 64;
    private const MAX_PART_BYTES = 400_000_000;

    public function __construct(private readonly ?FeedLoader $loader = null, private readonly ?VulnStore $store = null)
    {
    }

    /**
     * Build a bundle by downloading with $fetcher. Needs network access: run it on a connected host, never in a test with a real fetcher.
     *
     * @param list<string> $ecosystems OSV ecosystem names, e.g. `Debian:12`
     * @param ?string $secretKey base64 Ed25519 secret key (sodium_crypto_sign_keypair secret part) to sign the manifest, or null for an unsigned bundle
     * @return array{parts:int,bytes:int}
     */
    public static function export(VulnFeedFetcherInterface $fetcher, array $ecosystems, string $outPath, ?string $secretKey = null, ?\DateTimeImmutable $now = null): array
    {
        $zip = new \ZipArchive();
        if ($zip->open($outPath, \ZipArchive::CREATE | \ZipArchive::OVERWRITE) !== true) {
            throw new \RuntimeException('Cannot write the bundle file.');
        }
        $parts = [];
        $tmp = [];
        $bytes = 0;
        try {
            $jobs = [['kev', 'catalog', FeedUrls::KEV, 'kev.json']];
            foreach ($ecosystems as $i => $e) {
                $jobs[] = ['osv', $e, FeedUrls::osv($e), 'osv-' . ($i + 1) . '.zip'];
            }
            foreach ($jobs as [$kind, $scope, $url, $name]) {
                $r = $fetcher->fetch($url, null);
                if ($r->status !== 200 || $r->path === null) {
                    throw new \RuntimeException("Download of $kind $scope failed (" . ($r->error !== '' ? $r->error : 'http ' . $r->status) . ').');
                }
                $tmp[] = $r->path;
                $parts[] = ['name' => $name, 'kind' => $kind, 'scope' => $scope, 'sha256' => hash_file('sha256', $r->path), 'bytes' => (int) filesize($r->path)];
                $bytes += (int) filesize($r->path);
                $zip->addFile($r->path, $name);
            }
            $manifest = ['format' => self::FORMAT, 'created' => ($now ?? new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format('Y-m-d\TH:i:s\Z'), 'parts' => $parts];
            if ($secretKey !== null) {
                $sk = base64_decode($secretKey, true);
                if ($sk === false || strlen($sk) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
                    throw new \InvalidArgumentException('The signing key is not a base64 Ed25519 secret key.');
                }
                $manifest['signature'] = base64_encode(sodium_crypto_sign_detached(self::signedText($manifest), $sk));
            }
            $zip->addFromString('manifest.json', (string) json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
            $zip->close();
        } finally {
            foreach ($tmp as $t) {
                @unlink($t);
            }
        }

        return ['parts' => count($parts), 'bytes' => $bytes];
    }

    /**
     * Check a bundle without loading it: the manifest, the signature and every part's size and SHA-256. Needs no database.
     *
     * @param list<string> $trustedKeys base64 Ed25519 public keys a signature may verify against
     * @return array{signed:bool,created:string,parts:list<array{name:string,kind:string,scope:string,bytes:int}>}
     * @throws \RuntimeException the bundle is refused
     */
    public function inspect(string $path, bool $allowUnsigned = false, array $trustedKeys = []): array
    {
        $tmp = [];
        try {
            [$m, $signed, $paths] = $this->verified($path, $allowUnsigned, $trustedKeys, $tmp);
            $parts = [];
            foreach ($m['parts'] as $p) {
                $parts[] = ['name' => $p['name'], 'kind' => $p['kind'], 'scope' => (string) ($p['scope'] ?? ''), 'bytes' => (int) $p['bytes']];
            }
            unset($paths);

            return ['signed' => $signed, 'created' => (string) ($m['created'] ?? ''), 'parts' => $parts];
        } finally {
            foreach ($tmp as $t) {
                @unlink($t);
            }
        }
    }

    /**
     * @param list<string> $trustedKeys base64 Ed25519 public keys a signature may verify against
     * @return array{signed:bool,parts:int,advisories_changed:int,kev:int}
     * @throws \RuntimeException the bundle is refused; nothing has been loaded when this is thrown for a hash, format or signature problem
     */
    public function import(string $path, bool $allowUnsigned = false, array $trustedKeys = []): array
    {
        if ($this->loader === null) {
            throw new \LogicException('A bundle can only be imported with a loader (inspect() and export() need none).');
        }
        $tmp = [];
        try {
            [$m, $signed, $paths] = $this->verified($path, $allowUnsigned, $trustedKeys, $tmp);
            $changed = 0;
            $kev = 0;
            foreach ($m['parts'] as $p) {
                $t = $paths[$p['name']];
                if ($p['kind'] === 'kev') {
                    $kev = $this->loader->loadKev((string) file_get_contents($t));
                    $this->store?->recordSuccess('kev', 'catalog', null, $kev);
                } else {
                    $r = $this->loader->loadOsvArchive($t);
                    $changed += $r['changed'];
                    $this->store?->recordSuccess('osv', (string) ($p['scope'] ?? $p['name']), null, $r['seen']);
                }
            }
            if ($changed > 0) {
                $this->store?->refreshExploited();
                $this->store?->bumpGeneration();
            }

            return ['signed' => $signed, 'parts' => count($m['parts']), 'advisories_changed' => $changed, 'kev' => $kev];
        } finally {
            foreach ($tmp as $t) {
                @unlink($t);
            }
        }
    }

    /**
     * Verify everything and extract the parts to temporary files (listed in $tmp so the caller removes them).
     *
     * @param list<string> $trustedKeys
     * @param list<string> $tmp
     * @return array{0:array<string,mixed>,1:bool,2:array<string,string>} manifest, signed, part name => temp file
     */
    private function verified(string $path, bool $allowUnsigned, array $trustedKeys, array &$tmp): array
    {
        $zip = new \ZipArchive();
        if (!is_file($path) || $zip->open($path, \ZipArchive::RDONLY) !== true) {
            throw new \RuntimeException('The bundle is not a readable zip file.');
        }
        $paths = [];
        try {
            $raw = $zip->getFromName('manifest.json', 1_000_000);
            $m = is_string($raw) ? json_decode($raw, true, 16) : null;
            if (!is_array($m) || ($m['format'] ?? null) !== self::FORMAT || !is_array($m['parts'] ?? null) || $m['parts'] === [] || count($m['parts']) > self::MAX_PARTS) {
                throw new \RuntimeException('The bundle has no valid manifest.');
            }
            $signed = false;
            if (isset($m['signature'])) {
                $sig = is_string($m['signature']) ? base64_decode($m['signature'], true) : false;
                $text = self::signedText($m);
                $ok = false;
                foreach ($trustedKeys as $k) {
                    $pk = base64_decode($k, true);
                    if ($sig !== false && $pk !== false && strlen($sig) === SODIUM_CRYPTO_SIGN_BYTES && strlen($pk) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES && sodium_crypto_sign_verify_detached($sig, $text, $pk)) {
                        $ok = true;
                        break;
                    }
                }
                if (!$ok) {
                    throw new \RuntimeException('The bundle signature does not verify against a trusted key.');
                }
                $signed = true;
            } elseif (!$allowUnsigned) {
                throw new \RuntimeException('The bundle is not signed. Import it with the unsigned flag if you trust where it came from.');
            }
            foreach ($m['parts'] as $p) {
                $name = is_array($p) ? ($p['name'] ?? null) : null;
                $kind = is_array($p) ? ($p['kind'] ?? null) : null;
                if (!is_string($name) || preg_match('/^[A-Za-z0-9._-]{1,64}$/D', $name) !== 1 || !in_array($kind, ['osv', 'kev'], true) || !is_string($p['sha256'] ?? null) || preg_match('/^[0-9a-f]{64}$/D', $p['sha256']) !== 1) {
                    throw new \RuntimeException('The bundle manifest names an invalid part.');
                }
                $st = $zip->statName($name);
                if ($st === false || $st['size'] > self::MAX_PART_BYTES || $st['size'] !== (int) ($p['bytes'] ?? -1)) {
                    throw new \RuntimeException("The bundle part $name is missing or its size differs from the manifest.");
                }
                $t = tempnam(sys_get_temp_dir(), 'vulnbundle');
                if ($t === false) {
                    throw new \RuntimeException('No temporary file.');
                }
                $tmp[] = $t;
                $in = $zip->getStream($name);
                $out = fopen($t, 'wb');
                if ($in === false || $out === false) {
                    throw new \RuntimeException("Cannot read the bundle part $name.");
                }
                stream_copy_to_stream($in, $out, self::MAX_PART_BYTES);
                fclose($in);
                fclose($out);
                if (!hash_equals($p['sha256'], (string) hash_file('sha256', $t))) {
                    throw new \RuntimeException("The bundle part $name does not match its SHA-256 in the manifest.");
                }
                $paths[$name] = $t;
            }

            return [$m, $signed, $paths];
        } finally {
            $zip->close();
        }
    }

    /** @param array<string,mixed> $manifest */
    private static function signedText(array $manifest): string
    {
        unset($manifest['signature']);

        return (string) json_encode($manifest, JSON_UNESCAPED_SLASHES);
    }
}
