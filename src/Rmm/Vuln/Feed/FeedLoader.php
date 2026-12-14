<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln\Feed;

use RivetCore\Rmm\Vuln\OsvParser;
use RivetCore\Rmm\Vuln\VulnStore;

/** Loads feed content (OSV records, an OSV archive, the KEV catalogue) into the cache. The same code path serves the online sync and the offline bundle import. @internal */
final class FeedLoader
{
    /** Largest single record read from an archive (bytes) and most entries one archive may hold. */
    private const MAX_ENTRY = 4_000_000;
    private const MAX_ENTRIES = 2_000_000;
    /** The KEV catalogue is a few MB; anything bigger is not it. */
    public const MAX_KEV_BYTES = 40_000_000;
    /** A record that cannot be stored is skipped; this many in one archive means something is wrong with the archive or the database. */
    private const MAX_BAD_RECORDS = 200;

    public function __construct(private readonly VulnStore $store)
    {
    }

    /**
     * @param iterable<array<string,mixed>> $docs decoded OSV records
     * @return int records that were new or newer than the cached copy
     */
    public function loadAdvisories(iterable $docs, string $source = 'osv'): int
    {
        $changed = 0;
        foreach ($docs as $doc) {
            $adv = OsvParser::parse($doc);
            if ($adv !== null && $this->store->upsertAdvisory($adv, $source)) {
                ++$changed;
            }
        }

        return $changed;
    }

    /**
     * Read an OSV `all.zip`, from entry $start on, until the archive ends or $timeUp() says the budget is spent.
     *
     * @param (\Closure():bool)|null $timeUp
     * @return array{next:int,done:bool,changed:int,seen:int}
     */
    public function loadOsvArchive(string $zipPath, int $start = 0, ?\Closure $timeUp = null, string $source = 'osv'): array
    {
        $zip = new \ZipArchive();
        if ($zip->open($zipPath, \ZipArchive::RDONLY) !== true) {
            throw new \RuntimeException('The archive is not a readable zip file.');
        }
        try {
            $n = min($zip->numFiles, self::MAX_ENTRIES);
            $changed = 0;
            $seen = 0;
            $bad = 0;
            for ($i = max(0, $start); $i < $n; ++$i) {
                if ($timeUp !== null && ($i - $start) % 100 === 99 && $timeUp()) {
                    return ['next' => $i, 'done' => false, 'changed' => $changed, 'seen' => $seen];
                }
                $st = $zip->statIndex($i);
                if ($st === false || !str_ends_with(strtolower($st['name']), '.json') || $st['size'] > self::MAX_ENTRY) {
                    continue;
                }
                $raw = $zip->getFromIndex($i, self::MAX_ENTRY);
                $doc = is_string($raw) ? json_decode($raw, true, 32) : null;
                if (!is_array($doc)) {
                    continue;
                }
                ++$seen;
                try {
                    $changed += $this->loadAdvisories([$doc], $source);
                } catch (\Throwable $e) {
                    // one record the database refuses must not stop the feed for good (the cursor would restart at the same record every night)
                    if (++$bad > self::MAX_BAD_RECORDS) {
                        throw $e;
                    }
                }
            }

            return ['next' => $n, 'done' => true, 'changed' => $changed, 'seen' => $seen];
        } finally {
            $zip->close();
        }
    }

    /** Read a KEV file from disk with the size cap. */
    public function loadKevFile(string $path): int
    {
        $size = @filesize($path);
        if ($size === false || $size > self::MAX_KEV_BYTES) {
            throw new \InvalidArgumentException('The KEV file is missing or larger than any real catalogue.');
        }

        return $this->loadKev((string) file_get_contents($path));
    }

    /** @return int catalogue entries stored */
    public function loadKev(string $json): int
    {
        $d = json_decode($json, true, 16);
        if (!is_array($d) || !is_array($d['vulnerabilities'] ?? null) || $d['vulnerabilities'] === []) {
            throw new \InvalidArgumentException('The KEV catalogue has no "vulnerabilities" list.');
        }
        $entries = [];
        foreach ($d['vulnerabilities'] as $v) {
            $cve = is_array($v) ? ($v['cveID'] ?? null) : null;
            if (!is_string($cve) || preg_match('/^CVE-\d{4}-\d{4,9}$/D', $cve) !== 1) {
                continue;
            }
            $entries[$cve] = ['cve' => $cve, 'added' => self::day($v['dateAdded'] ?? null), 'due' => self::day($v['dueDate'] ?? null),
                'ransomware' => strtolower((string) ($v['knownRansomwareCampaignUse'] ?? '')) === 'known'];
        }
        if ($entries === []) {
            throw new \InvalidArgumentException('The KEV catalogue has no usable entry; the cached catalogue is kept.');
        }
        $n = $this->store->replaceKev(array_values($entries));
        $this->store->bumpGeneration();

        return $n;
    }

    private static function day(mixed $v): ?string
    {
        return is_string($v) && preg_match('/^(\d{4})-(\d{2})-(\d{2})$/D', $v, $m) === 1 && checkdate((int) $m[2], (int) $m[3], (int) $m[1]) ? $v : null;
    }
}
