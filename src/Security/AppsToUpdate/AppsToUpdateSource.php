<?php

declare(strict_types=1);

namespace RivetCore\Security\AppsToUpdate;

/**
 * "Apps that need updating", one list per source. Wazuh ({@see \RivetCore\Security\Wazuh\Packages\WazuhPackageReader}) is the first; an edition or a later
 * Core source (Rivet's own vulnerability engine, the patch module) answers the same shapes, so a page can merge sources without changing. A reader only reads
 * stored data and never asks a manager: nothing here makes a network call.
 *
 * Every row carries `sources` (a list, so a merged answer does not change shape), `can_install` (whether Rivet itself can install the update; Wazuh only
 * reports) and the text fields are the computers' own words: cleaned and cut, but the page must escape them.
 *
 * Access: `$visibleClientIds` is what {@see \RivetCore\Rmm\Authz\RmmAuthorizer::visibleClientIds()} returns (null = all). A client is also dropped unless the user
 * may view Security on it. Counts, totals and the `data` block cover only the clients that are left.
 *
 * @api
 */
interface AppsToUpdateSource
{
    /**
     * One row per app (name and type) over the computers in scope.
     *
     * Row: `name`, `type` (`os` for "Operating system updates"), `computers`, `versions` (installed, at most 10), `fixed_version` (string only when `fix_state` is `known`),
     * `fix_state` (`known`: every computer's rows give a fixed version and the highest is compared properly; `partial`: some do, or the versions cannot be compared, and
     * `fixed_versions` lists them; `none`: update to a newer version), `cve_count` (distinct CVEs when `cve_count_exact`, else the highest number on one computer: at
     * least that many), `cve_count_exact`, `evaluating_count` and `unknown_count` (CVEs that are still under evaluation or have no known severity: shown apart, never
     * the worst severity), `worst_severity`, `top_score`, `sources`, `can_install`.
     * `data`: `oldest_read_at`, `newest_read_at`, `computers_total`, `computers_read`, `computers_not_read`, `computers_cut`, `held`.
     *
     * @param list<int>|null $visibleClientIds
     * @return array{total:int,items:list<array<string,mixed>>,data:array<string,mixed>}
     */
    public function byApp(?int $actorUserId, ?array $visibleClientIds, AppsQuery $query): array;

    /**
     * The same rows for one computer (one row per app and installed version); `data` says when it was read and whether the last read was cut off.
     *
     * @param list<int>|null $visibleClientIds
     * @return array{total:int,items:list<array<string,mixed>>,data:array<string,mixed>}|null null when the computer is not one the caller may see
     */
    public function byDevice(?int $actorUserId, ?array $visibleClientIds, int $clientId, int $deviceId, AppsQuery $query): ?array;

    /**
     * The CVE ids of one app on one computer, worst first (at most 25; `cves_cut` says there are more).
     *
     * @param list<int>|null $visibleClientIds
     * @return array{name:string,type:string,version:string,cve_count:int,cves:list<string>,cves_cut:bool}|null
     */
    public function cves(?int $actorUserId, ?array $visibleClientIds, int $clientId, int $deviceId, string $name, string $type, string $version): ?array;
}
