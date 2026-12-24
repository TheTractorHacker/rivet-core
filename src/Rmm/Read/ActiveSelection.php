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
    /** One `NOT IN` list per this many ids; any number of lists can be combined, so the number of archived clients is not limited by it. */
    private const CHUNK = 500;

    /** Beyond this the statement would exceed what a database accepts as parameters: refused with a clear error instead of leaving some clients out. */
    public const MAX_ARCHIVED = 30000;

    /** @var list<int>|null asked of the tenancy adapter once per request (this object lives as long as the module) */
    private ?array $archivedIds = null;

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
     * The opposite, for the device table under `$alias`: the computers of archived clients, or null when there is none to leave out.
     *
     * @return array{0:string,1:list<int>}|null
     */
    public function ofArchivedClients(string $alias = 'd'): ?array
    {
        $ids = $this->archivedIds();

        return $ids === [] ? null : ['(' . implode(' OR ', array_map(static fn (array $c): string => "$alias.client_id IN (" . implode(',', array_fill(0, count($c), '?')) . ')', array_chunk($ids, self::CHUNK))) . ')', $ids];
    }

    /**
     * The condition automation adds: no computer of an archived client. Always true when there is none.
     *
     * @return array{0:string,1:list<int>}
     */
    public function notArchived(string $alias = 'd'): array
    {
        $a = $this->ofArchivedClients($alias);

        return $a === null ? ['1 = 1', []] : ['NOT ' . $a[0], $a[1]];
    }

    public function isArchived(int $clientId): bool
    {
        return in_array($clientId, $this->archivedIds(), true);
    }

    /** Forgets the archived clients read so far (a long-running process that keeps this object, a test that archives a client in the middle). */
    public function forget(): void
    {
        $this->archivedIds = null;
    }

    /** @return list<int> */
    private function archivedIds(): array
    {
        if ($this->archivedIds === null) {
            $ids = $this->archived === null ? [] : array_values(array_unique(array_map('intval', $this->archived->archivedClientIds())));
            if (count($ids) > self::MAX_ARCHIVED) {
                throw new \LengthException('More than ' . self::MAX_ARCHIVED . ' archived clients: the list of active computers cannot be built. Remove archived clients that have no computers from the answer of archivedClientIds().');
            }
            $this->archivedIds = $ids;
        }

        return $this->archivedIds;
    }

    /**
     * @param list<string> $conditions
     * @param list<int> $params
     */
    private function archivedClause(string $clientColumn, array &$conditions, array &$params): void
    {
        foreach (array_chunk($this->archivedIds(), self::CHUNK) as $chunk) {
            $conditions[] = "$clientColumn NOT IN (" . implode(',', array_fill(0, count($chunk), '?')) . ')';
            array_push($params, ...$chunk);
        }
    }
}
