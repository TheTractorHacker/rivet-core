<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Store;

/**
 * {@see CheckHistoryStore} that picks the real store on first use ({@see RmmDataStores::lazy()}): building the module must not read the settings row, because an
 * off module answers from its state file without touching the database. Every method delegates unchanged. Generated shape; keep it a plain delegate.
 *
 * @internal
 */
final class LazyCheckHistoryStore implements CheckHistoryStore, CheckHistoryBatchReader
{
    /** @param \Closure(): RmmDataStores $resolve */
    public function __construct(private readonly \Closure $resolve)
    {
    }

    private function inner(): CheckHistoryStore
    {
        return ($this->resolve)()->checkHistory();
    }

    public function append(int $deviceId, array $entries): void
    {
        $this->inner()->append($deviceId, $entries);
    }

    public function since(int $deviceId, string $checkKey, string $sinceUtc, int $limit): array
    {
        return $this->inner()->since($deviceId, $checkKey, $sinceUtc, $limit);
    }

    public function lastBefore(int $deviceId, string $checkKey, string $beforeUtc): ?array
    {
        return $this->inner()->lastBefore($deviceId, $checkKey, $beforeUtc);
    }

    public function sinceMany(int $deviceId, array $checkKeys, string $sinceUtc, int $limit): array
    {
        $in = $this->inner();
        if ($in instanceof CheckHistoryBatchReader) {
            return $in->sinceMany($deviceId, $checkKeys, $sinceUtc, $limit);
        }
        $out = [];
        foreach (array_unique($checkKeys) as $k) {
            $out[$k] = $in->since($deviceId, $k, $sinceUtc, $limit);
        }

        return $out;
    }

    public function lastBeforeMany(int $deviceId, array $checkKeys, string $beforeUtc): array
    {
        $in = $this->inner();
        if ($in instanceof CheckHistoryBatchReader) {
            return $in->lastBeforeMany($deviceId, $checkKeys, $beforeUtc);
        }
        $out = [];
        foreach (array_unique($checkKeys) as $k) {
            $r = $in->lastBefore($deviceId, $k, $beforeUtc);
            if ($r !== null) {
                $out[$k] = $r;
            }
        }

        return $out;
    }

    public function deleteOlderThan(string $cutoffUtc, int $limit): int
    {
        return $this->inner()->deleteOlderThan($cutoffUtc, $limit);
    }
}
