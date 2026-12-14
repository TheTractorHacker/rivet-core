<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Store;

/**
 * OPTIONAL companion of {@see CheckHistoryStore}: the same two reads for several checks of one device in ONE statement. A store that does not implement it
 * is read one check at a time ({@see \RivetCore\Rmm\Read\RmmReadModel::checkHistoryMany()} falls back), so adding it to a store is a pure optimisation.
 *
 * @api
 */
interface CheckHistoryBatchReader
{
    /**
     * Per check key, the results at or after $sinceUtc, oldest first, at most $limit each (the shape of {@see CheckHistoryStore::since()}). Keys with no
     * results are absent or an empty list.
     *
     * @param list<string> $checkKeys
     * @return array<string,list<array{status:string,detail:string,reported_at:string}>>
     */
    public function sinceMany(int $deviceId, array $checkKeys, string $sinceUtc, int $limit): array;

    /**
     * Per check key, the newest result strictly before $beforeUtc (the shape of {@see CheckHistoryStore::lastBefore()}); keys with none are absent.
     *
     * @param list<string> $checkKeys
     * @return array<string,array{status:string,reported_at:string}>
     */
    public function lastBeforeMany(int $deviceId, array $checkKeys, string $beforeUtc): array;
}
