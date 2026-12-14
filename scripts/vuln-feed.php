#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Offline feed bundles for application vulnerability scanning (docs/rmm/VULNERABILITIES.md). No database is used.
 *
 *   php scripts/vuln-feed.php export  --out=bundle.zip --ecosystem="Debian:12" [--ecosystem="Ubuntu:22.04:LTS" ...] [--secret-key-file=key.b64]
 *       Downloads the OSV archives and the CISA KEV catalogue (needs network: run it on a connected host) and writes a bundle with a manifest of SHA-256 hashes,
 *       signed with an Ed25519 key when --secret-key-file is given.
 *   php scripts/vuln-feed.php inspect --bundle=bundle.zip [--trusted-key=BASE64 ...] [--allow-unsigned]
 *       Verifies the manifest, the signature and every part's hash and size, prints the contents. Loads nothing.
 *   php scripts/vuln-feed.php keygen  --out=prefix
 *       Writes prefix.secret.b64 (mode 0600) and prefix.public.b64 and prints the public key.
 *
 * Importing into an installation is done by the edition (VulnActions::importBundle), which audits it. Exit status: 0 done, 1 refused or failed, 2 usage.
 */

use RivetCore\Rmm\Vuln\Feed\CurlVulnFeedFetcher;
use RivetCore\Rmm\Vuln\Feed\FeedBundle;

foreach ([__DIR__ . '/../vendor/autoload.php', __DIR__ . '/../../../autoload.php'] as $file) {
    if (is_file($file)) {
        require $file;
        break;
    }
}

$cmd = $argv[1] ?? '';
$opts = [];
foreach (array_slice($argv, 2) as $a) {
    if (preg_match('/^--([a-z-]+)(?:=(.*))?$/s', $a, $m) === 1) {
        $opts[$m[1]][] = $m[2] ?? '1';
    }
}
$one = static fn (string $k): ?string => isset($opts[$k]) ? (string) end($opts[$k]) : null;
$usage = static function (): never {
    fwrite(STDERR, "usage: vuln-feed.php export|inspect|keygen (see the header of this file)\n");
    exit(2);
};

switch ($cmd) {
    case 'keygen':
        $out = $one('out') ?? $usage();
        $kp = sodium_crypto_sign_keypair();
        file_put_contents("$out.secret.b64", base64_encode(sodium_crypto_sign_secretkey($kp)) . "\n");
        chmod("$out.secret.b64", 0600);
        file_put_contents("$out.public.b64", base64_encode(sodium_crypto_sign_publickey($kp)) . "\n");
        echo 'public key: ' . base64_encode(sodium_crypto_sign_publickey($kp)) . "\n";
        exit(0);
    case 'export':
        $out = $one('out') ?? $usage();
        $eco = $opts['ecosystem'] ?? $usage();
        $key = null;
        if (($kf = $one('secret-key-file')) !== null) {
            $key = trim((string) @file_get_contents($kf));
        }
        try {
            $r = FeedBundle::export(new CurlVulnFeedFetcher(), $eco, $out, $key);
        } catch (Throwable $e) {
            fwrite(STDERR, 'export failed: ' . $e->getMessage() . "\n");
            exit(1);
        }
        echo "wrote $out: {$r['parts']} parts, {$r['bytes']} bytes" . ($key !== null ? ', signed' : ', unsigned') . "\n";
        exit(0);
    case 'inspect':
        $bundle = $one('bundle') ?? $usage();
        try {
            $r = (new FeedBundle())->inspect($bundle, isset($opts['allow-unsigned']), $opts['trusted-key'] ?? []);
        } catch (Throwable $e) {
            fwrite(STDERR, 'refused: ' . $e->getMessage() . "\n");
            exit(1);
        }
        echo ($r['signed'] ? 'signed' : 'unsigned') . ", created {$r['created']}\n";
        foreach ($r['parts'] as $p) {
            echo "  {$p['kind']} {$p['scope']} {$p['name']} {$p['bytes']} bytes (hash ok)\n";
        }
        exit(0);
    default:
        $usage();
}
