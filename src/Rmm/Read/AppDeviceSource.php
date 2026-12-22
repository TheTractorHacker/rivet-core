<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Read;

/**
 * A source of "the computers behind one app or update" for `GET endpoint_devices/app_devices?kind=&key=`. Core answers the kinds `update` (a missing update, by its fleet row key)
 * and `vulnerability` (a vulnerable application, by the name {@see \RivetCore\Rmm\Vuln\VulnReadModel::topSoftware()} groups it by) itself; the kind `wazuh` is answered by the
 * security module's source (the same object that implements {@see \RivetCore\Security\AppsToUpdate\AppsToUpdateSource} can implement this too) and handed to the module as the
 * option `app_device_sources` (`['wazuh' => $source]`). Without one the kind answers 422 `invalid`.
 *
 * The answer has the shape of {@see UpdateDeviceList}: `{total, items}` with one item per computer (`device_id`, `client_id`, `hostname`, `asset_name`, `version`, `target_version`,
 * `state`, `blocked_by`, `last_seen_at`, `last_checkin_at`); `data` (optional) is merged into the answer's `data`. Computers that cannot take the update now (offline for long, a restart
 * pending) are LISTED and marked with `blocked_by`, never left out, so the total is the number of the list the row belongs to.
 *
 * Access: `$visibleClientIds` is what {@see \RivetCore\Rmm\Authz\RmmAuthorizer::visibleClientIds()} returns (null = all); the total and the items cover only the computers of those
 * clients that are active (see {@see ActiveSelection}). A key nobody the caller may see has answers like one that does not exist: null.
 *
 * @api
 */
interface AppDeviceSource
{
    /**
     * The states the source knows (the values `state` can have, and the filter accepts).
     *
     * @return list<string>
     */
    public function states(): array;

    /**
     * @param list<int>|null $visibleClientIds
     * @param array{q:string,sort:string,dir:string,limit:int,offset:int,state:?string} $options see {@see UpdateDeviceList::options()}
     * @return array{total:int,items:list<array<string,mixed>>,data?:array<string,mixed>}|null null when no computer the caller may see has the key
     */
    public function devices(?int $actorUserId, ?array $visibleClientIds, string $key, ?int $clientId, array $options): ?array;
}
