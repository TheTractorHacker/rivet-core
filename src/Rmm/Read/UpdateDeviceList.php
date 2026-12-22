<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Read;

use RivetCore\Rmm\Contracts\RmmAssetNamesInterface;
use RivetCore\Rmm\Support\Sql;

/**
 * The one shape of "the computers behind a row": for one missing update (by its fleet row key, the update id) and for one vulnerable application (by its name, as
 * {@see \RivetCore\Rmm\Vuln\VulnReadModel::topSoftware()} groups it). Both reads answer the same list, so a page, and later any other list of apps (for example the
 * packages of a security integration), draws it with one piece of code.
 *
 * Request options (all optional): `q` (part of the host name), `sort` (hostname, state, version, last_seen_at), `dir` (asc, desc), `limit` (1 to 100, default 50),
 * `offset`, and `state` (one of the states of the kind).
 *
 * The answer is `{total, items, data}` like the "apps to update" list of the security module ({@see \RivetCore\Security\AppsToUpdate\AppsToUpdateSource}), with the same
 * names for the request (`client_id`, `q`, `sort`, `dir`, `limit`, `offset`); `data` says what the rows are: `kind` (`update`, `vulnerability` or `wazuh`), `key`, `sources` (a list, as there)
 * and `can_install` (whether Rivet itself can install the update: true for an update, false for an application). The list there answers "which apps" and this one "which
 * computers", so the two can be joined by name and key later.
 *
 * One item: `device_id`, `client_id`, `hostname`, `asset_name` (the display name of the linked asset when the edition's assets adapter implements
 * {@see RmmAssetNamesInterface}, otherwise null; an edition that keeps a technician-set name can return it there), `version` (installed), `target_version` (the update's
 * version, or the version that fixes the application; null when none is known), `state`, `blocked_by` (null, or why the computer cannot take it now: `offline` when it has not reported for the offline threshold, `restart_pending` when it still waits for a restart; such computers are listed, never left out), `last_seen_at` (when this update or finding was last seen on the device) and
 * `last_checkin_at` (when the device last reported).
 *
 * States of an update: `available`, `declined`, `scheduled` (approved, waiting for its install window), `failed`, `installed` and `installed_pending_restart`
 * (installed, the update needs a restart and the device still reports one pending). States of an application: `available` (a fixed version is known) and `no_fix`.
 *
 * @api
 */
final class UpdateDeviceList
{
    public const SORTS = ['hostname', 'state', 'version', 'last_seen_at'];
    public const PATCH_STATES = ['available', 'declined', 'scheduled', 'failed', 'installed', 'installed_pending_restart'];
    public const APP_STATES = ['available', 'no_fix'];
    /** What a row can be behind: a missing update, a vulnerable application, a package the security module's Wazuh source reports. */
    public const KINDS = ['update', 'vulnerability', 'wazuh'];
    public const MAX_LIMIT = 100;
    public const DEFAULT_LIMIT = 50;
    private const MAX_Q = 80;

    /**
     * @param array<string,mixed> $in the request's query
     * @param list<string> $states the states the kind knows
     * @return array{q:string,sort:string,dir:string,limit:int,offset:int,state:?string}|string the options, or a message for a 422
     */
    public static function options(array $in, array $states): array|string
    {
        $sort = $in['sort'] ?? 'hostname';
        if (!is_string($sort) || !in_array($sort, self::SORTS, true)) {
            return 'sort must be one of ' . implode(', ', self::SORTS) . '.';
        }
        $dir = strtolower((string) ($in['dir'] ?? 'asc'));
        if ($dir !== 'asc' && $dir !== 'desc') {
            return 'dir must be asc or desc.';
        }
        $state = $in['state'] ?? null;
        if ($state !== null && $state !== '' && (!is_string($state) || !in_array($state, $states, true))) {
            return 'state must be one of ' . implode(', ', $states) . '.';
        }
        foreach (['limit', 'offset'] as $k) {
            if (isset($in[$k]) && $in[$k] !== '' && (!is_string($in[$k]) || !ctype_digit($in[$k]))) {
                return "$k must be a whole number.";
            }
        }
        $q = is_string($in['q'] ?? null) ? trim(mb_substr($in['q'], 0, self::MAX_Q)) : '';

        return ['q' => $q, 'sort' => $sort, 'dir' => $dir, 'state' => $state === '' ? null : $state,
            'limit' => max(1, min(self::MAX_LIMIT, (int) ($in['limit'] ?? self::DEFAULT_LIMIT))), 'offset' => max(0, min(1000000, (int) ($in['offset'] ?? 0)))];
    }

    /**
     * @param array{limit:int,offset:int,sort:string,dir:string} $o
     * @param array<string,mixed> $extra more keys of `data`
     * @param array{total:int,items:list<array<string,mixed>>} $r
     * @return array<string,mixed>
     */
    public static function answer(array $r, array $o, string $kind, string $key, array $extra = []): array
    {
        return ['total' => $r['total'], 'items' => $r['items'], 'limit' => $o['limit'], 'offset' => $o['offset'], 'sort' => $o['sort'], 'dir' => $o['dir'],
            'data' => ['kind' => $kind, 'key' => $key, 'sources' => [match ($kind) { 'update' => 'rivet_patch', 'vulnerability' => 'rivet_vuln', default => $kind }], 'can_install' => $kind === 'update'] + $extra];
    }

    /** The LIKE pattern of a search (escape character `!`). */
    public static function like(string $q): string
    {
        return '%' . str_replace(['!', '%', '_'], ['!!', '!%', '!_'], $q) . '%';
    }

    /**
     * ORDER BY of the list: the chosen column first, the host name and the device id after it so that the order never depends on the engine.
     *
     * @param array<string,string> $columns sort name => SQL expression
     */
    public static function orderBy(string $sort, string $dir, array $columns): string
    {
        $d = $dir === 'desc' ? 'DESC' : 'ASC';

        return $columns[$sort] . " $d, d.hostname, d.device_id";
    }

    /**
     * @param list<array<string,mixed>> $rows rows with device_id, client_id, hostname, asset_id, version, target_version, state, last_seen_at, last_checkin_at, pending_reboot
     * @param ?string $offlineBefore the UTC time a computer must have reported since to count as online (null = nobody is marked offline)
     * @return list<array<string,mixed>>
     */
    public static function items(array $rows, ?RmmAssetNamesInterface $names, ?string $offlineBefore = null): array
    {
        $ids = [];
        foreach ($rows as $r) {
            if ($r['asset_id'] !== null && (int) $r['asset_id'] > 0) {
                $ids[(int) $r['asset_id']] = (int) $r['asset_id'];
            }
        }
        $byAsset = $ids !== [] && $names !== null ? $names->assetNames(array_values($ids)) : [];

        return array_map(static function (array $r) use ($byAsset, $offlineBefore): array {
            $aid = $r['asset_id'] === null ? 0 : (int) $r['asset_id'];
            $target = (string) ($r['target_version'] ?? '');
            $seen = $r['last_checkin_at'] === null ? null : (string) $r['last_checkin_at'];
            $state = (string) $r['state'];
            $blocked = null;
            if ($state !== 'installed') {   // an installed update has nothing left to do; every other state is marked when the computer cannot take it now
                if ($offlineBefore !== null && ($seen === null || $seen < $offlineBefore)) {
                    $blocked = 'offline';
                } elseif ((int) ($r['pending_reboot'] ?? 0) === 1) {
                    $blocked = 'restart_pending';
                }
            }

            return ['device_id' => (int) $r['device_id'], 'client_id' => (int) $r['client_id'], 'hostname' => (string) $r['hostname'],
                'asset_name' => $aid > 0 && isset($byAsset[$aid]) ? (string) $byAsset[$aid] : null, 'version' => (string) $r['version'], 'target_version' => $target === '' ? null : $target,
                'state' => $state, 'blocked_by' => $blocked, 'last_seen_at' => Sql::iso($r['last_seen_at'] === null ? null : (string) $r['last_seen_at']),
                'last_checkin_at' => Sql::iso($r['last_checkin_at'] === null ? null : (string) $r['last_checkin_at'])];
        }, $rows);
    }
}
