<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Read;

use RivetCore\Rmm\Contracts\RmmArchivedClientsInterface;

/**
 * Which computers a fleet list counts and a bulk decision acts on: ACTIVE ones, that is not retired, not revoked, and not of an archived client (when the edition says
 * which clients are archived, {@see RmmArchivedClientsInterface}). The caller's visibility is applied on top of this by the caller. Lists, counts, approve, decline and the
 * "computers behind this update" list all use this one selection, so the number on a row is the number of computers a click on it reaches.
 *
 * A computer that comes back from retirement is simply not covered by what was decided while it was away: its updates are still `available` and need a decision of their own.
 *
 * @api
 */
final class ActiveSelection
{
    private const MAX_ARCHIVED = 500;

    public function __construct(private readonly ?RmmArchivedClientsInterface $archived = null)
    {
    }

    /**
     * For a query that has the device table joined under `$alias`.
     *
     * @return array{0:string,1:list<int>} a condition (no leading AND) and its parameters
     */
    public function joined(string $alias = 'd', ?string $clientColumn = null): array
    {
        $c = ["$alias.retired_at IS NULL", "$alias.revoked_at IS NULL"];
        $p = [];
        $this->archivedClause($clientColumn ?? "$alias.client_id", $c, $p);

        return [implode(' AND ', $c), $p];
    }

    /**
     * For a query on a table with a device id and a client id column and no device table (`rmm_patch_available`).
     *
     * @return array{0:string,1:list<int>} a condition (no leading AND) and its parameters
     */
    public function rows(string $deviceColumn = 'device_id', string $clientColumn = 'client_id'): array
    {
        $c = ["$deviceColumn IN (SELECT ad.device_id FROM endpoint_agent_devices ad WHERE ad.retired_at IS NULL AND ad.revoked_at IS NULL)"];
        $p = [];
        $this->archivedClause($clientColumn, $c, $p);

        return [implode(' AND ', $c), $p];
    }

    /**
     * @param list<string> $conditions
     * @param list<int> $params
     */
    private function archivedClause(string $clientColumn, array &$conditions, array &$params): void
    {
        $ids = $this->archived === null ? [] : array_slice(array_values(array_unique(array_map('intval', $this->archived->archivedClientIds()))), 0, self::MAX_ARCHIVED);
        if ($ids !== []) {
            $conditions[] = "$clientColumn NOT IN (" . implode(',', array_fill(0, count($ids), '?')) . ')';
            array_push($params, ...$ids);
        }
    }
}
