<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Scripts;

use RivetCore\Rmm\Contracts\RmmTenancyInterface;
use RivetCore\Rmm\Exec\ExecutionContext;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Rmm\Suspension\SuspensionStore;
use RivetCore\Rmm\Tags\GroupService;
use RivetCore\Rmm\Tags\TagService;

/**
 * Which devices a run or a schedule reaches. A target is `{type, id}` with type `device`, `tag`, `group`, `client`, `site`, `policy` (every device
 * a policy is assigned to) or `all`. Only live devices linked to an asset can receive a job, so only they are counted and returned; a caller
 * restricted to some clients passes the visible client ids and never sees (or reaches) a device outside them. Devices of archived clients (when the edition says which,
 * {@see \RivetCore\Rmm\Read\ActiveSelection}) are left out of every target except `device`, a person's choice of one computer; schedules leave them out there too.
 *
 * COMPUTERS MANAGED BY ANOTHER RMM (`device_automation_disabled`). They are left out unless the caller passes `$includeOtherRmm`: a script a person starts and a
 * schedule whose `include_other_rmm` is on do, everything else (the default) does not. {@see reach()} and {@see reachMany()} count both sides.
 *
 * @api
 */
final class TargetResolver
{
    public const TYPES = ['device', 'tag', 'group', 'client', 'site', 'policy', 'all'];

    public function __construct(private readonly Sql $sql, private readonly ?RmmTenancyInterface $tenancy = null, private readonly ?\RivetCore\Rmm\Read\ActiveSelection $active = null)
    {
    }

    private string $clientLabel = 'client';

    /** What the edition calls a client in text a person reads (module option `client_label`). @internal */
    public function setClientLabel(string $label): void
    {
        $this->clientLabel = $label;
    }

    /** @internal */
    public function clientLabel(): string
    {
        return $this->clientLabel;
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
     * The condition a schedule adds to its target, whatever its type: no computer of an archived client.
     *
     * @return array{0:string,1:list<mixed>}
     */
    public function scheduled(): array
    {
        return $this->active?->notArchived() ?? ['1 = 1', []];
    }

    /**
     * The computers of archived clients as a condition on alias d, or null when there is none.
     *
     * @return array{0:string,1:list<mixed>}|null
     */
    public function archived(): ?array
    {
        return $this->active?->ofArchivedClients();
    }

    /**
     * The computers of archived clients a target would reach, in id order after a cursor.
     *
     * @internal
     * @param list<string> $platforms
     * @param array{0:string,1:list<mixed>} $extra more conditions on alias d: [sql, params]
     * @return list<int> device ids
     */
    public function ofArchived(string $type, int $id, array $platforms, int $afterDeviceId, int $limit, array $extra, bool $includeOtherRmm = false): array
    {
        $archived = $this->archived();
        if ($archived === null) {
            return [];
        }
        [$where, $p] = $this->where($type, $id, null, $platforms, $includeOtherRmm, true);

        return array_map(intval(...), array_column($this->sql->all("SELECT d.device_id FROM endpoint_agent_devices d WHERE $where AND {$archived[0]} AND ({$extra[0]}) AND d.device_id > ? ORDER BY d.device_id LIMIT " . max(1, min(10000, $limit)),
            [...$p, ...$archived[1], ...$extra[1], $afterDeviceId]), 'device_id'));
    }

    /** @internal */
    public function active(): ?\RivetCore\Rmm\Read\ActiveSelection
    {
        return $this->active;
    }

    /**
     * How many devices a target reaches now, and how many of them another RMM manages.
     *
     * @param list<int>|null $visibleClientIds null = every client; else only their devices are counted
     * @param list<string> $platforms
     * @return array{device_count:int,other_rmm_count:int,skipped_other_rmm:int} `device_count`: devices reached; `other_rmm_count`: how many of those another RMM
     *         manages; `skipped_other_rmm`: devices left out because `$includeOtherRmm` is false. Computers of archived clients are in none of them
     * @param bool $schedule a schedule leaves archived clients out for a `device` target too
     */
    public function reach(string $type, int $id, ?array $visibleClientIds, array $platforms, bool $includeOtherRmm, bool $schedule = false): array
    {
        return $this->reachMany([['type' => $type, 'id' => $id, 'platforms' => $platforms, 'include_other_rmm' => $includeOtherRmm, 'schedule' => $schedule]], $visibleClientIds)[0];
    }

    /**
     * {@see reach()} for a list of targets, with one query per target TYPE in the list (at most seven), however many targets there are.
     *
     * @param array<array-key,array{type:string,id:int,platforms:list<string>,include_other_rmm:bool,schedule?:bool}> $targets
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
        /** @var array<string,array<int,list<array{os:string,other:bool,gone:bool,n:int}>>> $found */
        $found = [];
        [$scope, $sp] = TagService::scope($visibleClientIds, 'd');
        [$gone, $gp] = $this->archived() ?? ['1 = 0', []];
        foreach ($ids as $type => $list) {
            [$members, $mp] = self::members($type, array_values($list));
            if ($members === null) {
                continue;
            }
            foreach ($this->sql->all("SELECT m.target_id, d.os, d.device_automation_disabled, CASE WHEN $gone THEN 1 ELSE 0 END AS gone, COUNT(*) AS n FROM ($members) m JOIN endpoint_agent_devices d ON d.device_id = m.device_id
                WHERE " . self::LIVE . "$scope GROUP BY m.target_id, d.os, d.device_automation_disabled, gone", [...$gp, ...$mp, ...$sp]) as $r) {
                $found[$type][(int) $r['target_id']][] = ['os' => strtolower((string) $r['os']), 'other' => (int) $r['device_automation_disabled'] !== 0, 'gone' => (int) $r['gone'] === 1, 'n' => (int) $r['n']];
            }
        }
        $out = [];
        foreach ($targets as $key => $t) {
            $own = 0;
            $other = 0;
            foreach ($found[$t['type']][$t['type'] === 'all' ? 0 : $t['id']] ?? [] as $g) {
                if (($t['platforms'] !== [] && !in_array($g['os'], $t['platforms'], true)) || ($g['gone'] && ($t['type'] !== 'device' || ($t['schedule'] ?? false)))) {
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
    private function where(string $type, int $id, ?array $visibleClientIds, array $platforms, bool $includeOtherRmm, bool $archivedToo = false): array
    {
        $w = [self::LIVE];
        if (!$includeOtherRmm) {
            $w[] = 'd.device_automation_disabled = 0';   // the safe default: a caller has to ask for these computers
        }
        $p = [];
        if ($platforms !== []) {
            $w[] = 'd.os IN (' . implode(',', array_fill(0, count($platforms), '?')) . ')';
            array_push($p, ...$platforms);
        }
        if (!$archivedToo && $type !== 'device' && ($archived = $this->archived()) !== null) {
            $w[] = 'NOT ' . $archived[0];
            array_push($p, ...$archived[1]);
        }
        [$mw, $mp] = $this->named($type, $id, $visibleClientIds);

        return [implode(' AND ', [...$w, ...$mw]), [...$p, ...$mp]];
    }

    /**
     * What the target names, before the question which of those devices can run anything.
     *
     * @param list<int>|null $visibleClientIds
     * @return array{0:list<string>,1:list<mixed>}
     */
    private function named(string $type, int $id, ?array $visibleClientIds): array
    {
        $w = [];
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
        [$vs, $vp] = TagService::scope($visibleClientIds, 'd');
        if ($vs !== '') {
            $w[] = ltrim(substr($vs, 4));   // " AND (...)" -> "(...)"
            array_push($p, ...$vp);
        }

        return [$w, $p];
    }

    /**
     * Why a computer of a target cannot run a script, in the order they are looked at: each computer is counted once. The texts are for one and for several computers;
     * {@see explain()} puts the edition's word (`client_label`) in the place of "client".
     */
    public const LEFT_OUT = [
        'not_enrolled' => ['is no longer enrolled', 'are no longer enrolled'],
        'not_linked' => ['is not linked to an asset', 'are not linked to an asset'],
        'archived_client' => ['belongs to an archived client', 'belong to an archived client'],
        'automation_disabled' => ['is managed by another RMM', 'are managed by another RMM'],
        'wrong_os' => ['has an operating system this script is not for', 'have an operating system this script is not for'],
        'suspended' => ['is suspended from running scripts', 'are suspended from running scripts'],
        'agent_too_old' => ['has an agent that is too old for it', 'have an agent that is too old for it'],
    ];

    /**
     * How many computers of a target can run a script, and why the others cannot. Counts only computers the caller may see and says nothing about the rest.
     *
     * @param list<int>|null $visibleClientIds null = every client
     * @param list<string> $platforms device operating systems the script runs on
     * @param string $jobType the job type of the script's language
     * @param bool $schedule a schedule leaves out archived clients for a `device` target too
     * @param bool $includeOtherRmm the run or schedule includes computers managed by another RMM: that is then no reason
     * @return array{can_run:int,reasons:list<array{reason:string,count:int,text:string}>,text:string} `text` is a sentence when nothing can run, else ''
     */
    public function explain(string $type, int $id, ?array $visibleClientIds, array $platforms, string $jobType, string $context = ExecutionContext::SYSTEM, bool $schedule = false, bool $includeOtherRmm = false): array
    {
        $case = ['WHEN d.revoked_at IS NOT NULL OR d.retired_at IS NOT NULL THEN \'not_enrolled\'', 'WHEN d.link_state <> \'linked\' OR d.asset_id IS NULL THEN \'not_linked\''];
        $p = [];
        if (($schedule || $type !== 'device') && ($archived = $this->archived()) !== null) {
            $case[] = "WHEN {$archived[0]} THEN 'archived_client'";
            $p = $archived[1];
        }
        if (!$includeOtherRmm) {
            $case[] = "WHEN d.device_automation_disabled = 1 THEN 'automation_disabled'";
        }
        if ($platforms !== []) {
            $case[] = 'WHEN d.os IS NULL OR d.os NOT IN (' . implode(',', array_fill(0, count($platforms), '?')) . ") THEN 'wrong_os'";
            array_push($p, ...$platforms);
        }
        $case[] = 'WHEN ' . SuspensionStore::reaches('d') . " THEN 'suspended'";
        // as JobService: a device that announced job types runs only those; a context other than system is never assumed
        $old = 'st.capabilities_json LIKE \'%"job:%\' AND st.capabilities_json NOT LIKE ?';
        $p[] = '%"job:' . $jobType . '"%';
        if (($cap = ExecutionContext::capability($context)) !== null) {
            $old .= ' OR COALESCE(st.capabilities_json, \'\') NOT LIKE ?';
            $p[] = '%"' . $cap . '"%';
        }
        $case[] = "WHEN $old THEN 'agent_too_old'";
        [$w, $mp] = $this->named($type, $id, $visibleClientIds);
        $rows = array_column($this->sql->all('SELECT x.why, COUNT(*) AS n FROM (SELECT CASE ' . implode(' ', $case) . " ELSE '' END AS why FROM endpoint_agent_devices d LEFT JOIN rmm_device_state st ON st.device_id = d.device_id"
            . ($w === [] ? '' : ' WHERE ' . implode(' AND ', $w)) . ') x GROUP BY x.why', [...$p, ...$mp]), 'n', 'why');
        $out = ['can_run' => (int) ($rows[''] ?? 0), 'reasons' => [], 'text' => ''];
        foreach (self::LEFT_OUT as $why => [$one, $many]) {
            if (($n = (int) ($rows[$why] ?? 0)) > 0) {
                $out['reasons'][] = ['reason' => $why, 'count' => $n, 'text' => "$n " . str_replace('client', $this->clientLabel, $n === 1 ? $one : $many)];
            }
        }
        if ($out['can_run'] === 0) {
            $out['text'] = 'No computer of this target can run the script' . ($out['reasons'] === [] ? '.' : ': ' . implode(', ', array_column($out['reasons'], 'text')) . '.');
        }

        return $out;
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
