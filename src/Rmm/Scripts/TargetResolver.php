<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Scripts;

use RivetCore\Rmm\Contracts\RmmTenancyInterface;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Rmm\Tags\GroupService;
use RivetCore\Rmm\Tags\TagService;

/**
 * Which devices a run or a schedule reaches. A target is `{type, id}` with type `device`, `tag`, `group`, `client`, `site`, `policy` (every device
 * a policy is assigned to) or `all`. Only live devices linked to an asset can receive a job, so only they are counted and returned; a caller
 * restricted to some clients passes the visible client ids and never sees (or reaches) a device outside them.
 *
 * COMPUTERS MANAGED BY ANOTHER RMM (`device_automation_disabled`). They are left out unless the caller passes `$includeOtherRmm`: a script a person starts and a
 * schedule whose `include_other_rmm` is on do, everything else (the default) does not. {@see reach()} and {@see reachMany()} count both sides.
 *
 * @api
 */
final class TargetResolver
{
    public const TYPES = ['device', 'tag', 'group', 'client', 'site', 'policy', 'all'];

    public function __construct(private readonly Sql $sql, private readonly ?RmmTenancyInterface $tenancy = null)
    {
    }

    /**
     * @param mixed $in {type, id?}
     * @return array{0:?array{type:string,id:int},1:?string} [target, error]
     */
    public function validate(mixed $in): array
    {
        return $this->validateFor($in, null);
    }

    /**
     * {@see validate()} for a caller limited to some clients (TEN-9): a device or a client outside `$visibleClientIds` "does not exist", the same answer as an id that
     * does not exist, so the answer tells nothing about other clients. `null` = every client.
     *
     * @param mixed $in {type, id?}
     * @param list<int>|null $visibleClientIds
     * @return array{0:?array{type:string,id:int},1:?string} [target, error]
     */
    public function validateFor(mixed $in, ?array $visibleClientIds): array
    {
        if (!is_array($in)) {
            return [null, 'A target is {"type": ..., "id": ...}.'];
        }
        $type = $in['type'] ?? null;
        if (!is_string($type) || !in_array($type, self::TYPES, true)) {
            return [null, 'target.type must be ' . implode(', ', self::TYPES) . '.'];
        }
        $idRaw = $in['id'] ?? 0;
        $id = is_int($idRaw) ? $idRaw : (is_string($idRaw) && ctype_digit($idRaw) ? (int) $idRaw : -1);
        if ($type === 'all') {
            return [['type' => 'all', 'id' => 0], null];
        }
        if ($id <= 0) {
            return [null, "target.id is required for a $type target."];
        }
        $exists = match ($type) {
            'device' => ($dev = $this->sql->one('SELECT client_id FROM endpoint_agent_devices WHERE device_id = ?', [$id])) !== null
                && ($visibleClientIds === null || in_array((int) $dev['client_id'], $visibleClientIds, true)),
            'tag' => $this->sql->one('SELECT tag_id FROM rmm_tags WHERE tag_id = ?', [$id]) !== null,
            'group' => $this->sql->one('SELECT group_id FROM rmm_groups WHERE group_id = ?', [$id]) !== null,
            'policy' => $this->sql->one('SELECT policy_id FROM rmm_policies WHERE policy_id = ?', [$id]) !== null,
            'client' => ($this->tenancy === null || $this->tenancy->clientName($id) !== null) && ($visibleClientIds === null || in_array($id, $visibleClientIds, true)),
            default => true,
        };

        return $exists ? [['type' => $type, 'id' => $id], null] : [null, "That $type does not exist."];
    }

    /**
     * @param list<int>|null $visibleClientIds null = every client
     * @param list<string> $platforms device operating systems the work can run on ([] = any)
     * @param bool $includeOtherRmm also count computers managed by another RMM
     */
    public function count(string $type, int $id, ?array $visibleClientIds, array $platforms = [], bool $includeOtherRmm = false): int
    {
        [$where, $p] = $this->where($type, $id, $visibleClientIds, $platforms, $includeOtherRmm);

        return (int) $this->sql->val("SELECT COUNT(*) FROM endpoint_agent_devices d WHERE $where", $p);
    }

    /**
     * Devices in id order after a cursor.
     *
     * @param list<int>|null $visibleClientIds
     * @param list<string> $platforms
     * @param array{0:string,1:list<mixed>}|null $extra more conditions on alias d: [sql, params]
     * @param bool $includeOtherRmm also return computers managed by another RMM
     * @return list<array<string,mixed>> endpoint_agent_devices rows
     */
    public function devices(string $type, int $id, ?array $visibleClientIds, array $platforms, int $afterDeviceId, int $limit, ?array $extra = null, bool $includeOtherRmm = false): array
    {
        [$where, $p] = $this->where($type, $id, $visibleClientIds, $platforms, $includeOtherRmm);
        if ($extra !== null) {
            $where .= ' AND (' . $extra[0] . ')';
            $p = [...$p, ...$extra[1]];
        }
        $limit = max(1, min(10000, $limit));

        return $this->sql->all("SELECT d.* FROM endpoint_agent_devices d WHERE $where AND d.device_id > ? ORDER BY d.device_id LIMIT $limit", [...$p, $afterDeviceId]);
    }

    /**
     * How many devices a target reaches now, and how many of them another RMM manages.
     *
     * @param list<int>|null $visibleClientIds null = every client; else only their devices are counted
     * @param list<string> $platforms
     * @return array{device_count:int,other_rmm_count:int,skipped_other_rmm:int} `device_count`: devices reached; `other_rmm_count`: how many of those another RMM
     *         manages; `skipped_other_rmm`: devices left out because `$includeOtherRmm` is false
     */
    public function reach(string $type, int $id, ?array $visibleClientIds, array $platforms, bool $includeOtherRmm): array
    {
        return $this->reachMany([['type' => $type, 'id' => $id, 'platforms' => $platforms, 'include_other_rmm' => $includeOtherRmm]], $visibleClientIds)[0];
    }

    /**
     * {@see reach()} for a list of targets, with one query per target TYPE in the list (at most seven), however many targets there are.
     *
     * @param array<array-key,array{type:string,id:int,platforms:list<string>,include_other_rmm:bool}> $targets
     * @param list<int>|null $visibleClientIds
     * @return array<array-key,array{device_count:int,other_rmm_count:int,skipped_other_rmm:int}> under the keys of `$targets`
     */
    public function reachMany(array $targets, ?array $visibleClientIds): array
    {
        $ids = [];
        foreach ($targets as $t) {
            $id = $t['type'] === 'all' ? 0 : $t['id'];
            $ids[$t['type']][$id] = $id;
        }
        /** @var array<string,array<int,list<array{os:string,other:bool,n:int}>>> $found */
        $found = [];
        [$scope, $sp] = TagService::scope($visibleClientIds, 'd');
        foreach ($ids as $type => $list) {
            [$members, $mp] = self::members($type, array_values($list));
            if ($members === null) {
                continue;
            }
            foreach ($this->sql->all("SELECT m.target_id, d.os, d.device_automation_disabled, COUNT(*) AS n FROM ($members) m JOIN endpoint_agent_devices d ON d.device_id = m.device_id
                WHERE " . self::LIVE . "$scope GROUP BY m.target_id, d.os, d.device_automation_disabled", [...$mp, ...$sp]) as $r) {
                $found[$type][(int) $r['target_id']][] = ['os' => strtolower((string) $r['os']), 'other' => (int) $r['device_automation_disabled'] !== 0, 'n' => (int) $r['n']];
            }
        }
        $out = [];
        foreach ($targets as $key => $t) {
            $own = 0;
            $other = 0;
            foreach ($found[$t['type']][$t['type'] === 'all' ? 0 : $t['id']] ?? [] as $g) {
                if ($t['platforms'] !== [] && !in_array($g['os'], $t['platforms'], true)) {
                    continue;
                }
                $g['other'] ? $other += $g['n'] : $own += $g['n'];
            }
            $out[$key] = ['device_count' => $own + ($t['include_other_rmm'] ? $other : 0), 'other_rmm_count' => $t['include_other_rmm'] ? $other : 0, 'skipped_other_rmm' => $t['include_other_rmm'] ? 0 : $other];
        }

        return $out;
    }

    /** Only a live device linked to an asset can receive a job (alias d). */
    private const LIVE = "d.revoked_at IS NULL AND d.retired_at IS NULL AND d.link_state = 'linked' AND d.asset_id IS NOT NULL";

    /**
     * The devices of many targets of one type as a sub-select of distinct (target_id, device_id) rows: the same membership rules as {@see where()}.
     *
     * @param list<int> $ids
     * @return array{0:?string,1:list<int>} null for a type that does not exist
     */
    private static function members(string $type, array $ids): array
    {
        $in = implode(',', array_fill(0, count($ids), '?'));
        $dev = 'endpoint_agent_devices x';
        switch ($type) {
            case 'all':
                return ["SELECT 0 AS target_id, x.device_id FROM $dev", []];
            case 'device':
                return ["SELECT x.device_id AS target_id, x.device_id FROM $dev WHERE x.device_id IN ($in)", $ids];
            case 'client':
                return ["SELECT x.client_id AS target_id, x.device_id FROM $dev WHERE x.client_id IN ($in)", $ids];
            case 'site':
                return ["SELECT x.location_id AS target_id, x.device_id FROM $dev WHERE x.location_id IN ($in)", $ids];
            case 'tag':
                return ["SELECT DISTINCT dt.tag_id AS target_id, dt.device_id FROM rmm_device_tags dt WHERE dt.tag_id IN ($in)", $ids];
            case 'group':
                return ["SELECT gd.group_id AS target_id, gd.device_id FROM rmm_group_devices gd WHERE gd.group_id IN ($in)
                    UNION SELECT gt.group_id, dt.device_id FROM rmm_group_tags gt JOIN rmm_device_tags dt ON dt.tag_id = gt.tag_id WHERE gt.group_id IN ($in)", [...$ids, ...$ids]];
            case 'policy':
                $a = "FROM rmm_policy_assignments a JOIN";
                $w = "a.policy_id IN ($in)";

                return ["SELECT a.policy_id AS target_id, x.device_id $a $dev ON a.scope_type = 'global' OR (a.scope_type = 'client' AND x.client_id = a.scope_id)
                        OR (a.scope_type = 'site' AND x.location_id = a.scope_id) OR (a.scope_type = 'device' AND x.device_id = a.scope_id) WHERE $w
                    UNION SELECT a.policy_id, dt.device_id $a rmm_device_tags dt ON dt.tag_id = a.scope_id WHERE a.scope_type = 'tag' AND $w
                    UNION SELECT a.policy_id, gd.device_id $a rmm_group_devices gd ON gd.group_id = a.scope_id WHERE a.scope_type = 'group' AND $w
                    UNION SELECT a.policy_id, dt.device_id $a rmm_group_tags gt ON gt.group_id = a.scope_id JOIN rmm_device_tags dt ON dt.tag_id = gt.tag_id WHERE a.scope_type = 'group' AND $w",
                    [...$ids, ...$ids, ...$ids, ...$ids]];
            default:
                return [null, []];
        }
    }

    /**
     * @param list<int>|null $visibleClientIds
     * @param list<string> $platforms
     * @return array{0:string,1:list<mixed>}
     */
    private function where(string $type, int $id, ?array $visibleClientIds, array $platforms, bool $includeOtherRmm): array
    {
        $w = [self::LIVE];
        if (!$includeOtherRmm) {
            $w[] = 'd.device_automation_disabled = 0';   // the safe default: a caller has to ask for these computers
        }
        $p = [];
        switch ($type) {
            case 'device':
                $w[] = 'd.device_id = ?';
                $p[] = $id;
                break;
            case 'tag':
                $w[] = 'EXISTS (SELECT 1 FROM rmm_device_tags dt WHERE dt.device_id = d.device_id AND dt.tag_id = ?)';
                $p[] = $id;
                break;
            case 'group':
                $w[] = GroupService::membershipPredicate('d');
                array_push($p, $id, $id);
                break;
            case 'client':
                $w[] = 'd.client_id = ?';
                $p[] = $id;
                break;
            case 'site':
                $w[] = 'd.location_id = ?';
                $p[] = $id;
                break;
            case 'policy':
                [$sql, $pp] = $this->policyScope($id);
                $w[] = $sql;
                array_push($p, ...$pp);
                break;
            default:
                break;
        }
        if ($platforms !== []) {
            $w[] = 'd.os IN (' . implode(',', array_fill(0, count($platforms), '?')) . ')';
            array_push($p, ...$platforms);
        }
        [$vs, $vp] = TagService::scope($visibleClientIds, 'd');
        if ($vs !== '') {
            $w[] = ltrim(substr($vs, 4));   // " AND (...)" -> "(...)"
            array_push($p, ...$vp);
        }

        return [implode(' AND ', $w), $p];
    }

    /**
     * The devices a policy's assignments reach, as one SQL condition on alias d.
     *
     * @return array{0:string,1:list<mixed>}
     */
    private function policyScope(int $policyId): array
    {
        $or = [];
        $p = [];
        foreach ($this->sql->all('SELECT scope_type, scope_id FROM rmm_policy_assignments WHERE policy_id = ?', [$policyId]) as $a) {
            $sid = (int) $a['scope_id'];
            switch ($a['scope_type']) {
                case 'global':
                    return ['1 = 1', []];
                case 'client':
                    $or[] = 'd.client_id = ?';
                    $p[] = $sid;
                    break;
                case 'site':
                    $or[] = 'd.location_id = ?';
                    $p[] = $sid;
                    break;
                case 'device':
                    $or[] = 'd.device_id = ?';
                    $p[] = $sid;
                    break;
                case 'tag':
                    $or[] = 'EXISTS (SELECT 1 FROM rmm_device_tags dt WHERE dt.device_id = d.device_id AND dt.tag_id = ?)';
                    $p[] = $sid;
                    break;
                case 'group':
                    $or[] = GroupService::membershipPredicate('d');
                    array_push($p, $sid, $sid);
                    break;
            }
        }

        return $or === [] ? ['1 = 0', []] : ['(' . implode(' OR ', $or) . ')', $p];
    }
}
