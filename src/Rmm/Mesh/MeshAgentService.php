<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Mesh;

use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Device\DeviceRepository;
use RivetCore\Rmm\Enrollment\DeviceValidator;
use RivetCore\Rmm\RmmEvent;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\DailyBudget;
use RivetCore\Rmm\Support\RmmEventPublisher;
use RivetCore\Rmm\Support\Sql;

/**
 * The server side of the optional MeshCentral agent: the Mesh block an installer carries, what a device reports about its Mesh agent (the
 * `mesh_agent` member of a check-in) and the automatic mapping of the reported node id to the device.
 *
 * Mapping rules (checked in this order, only while Mesh is enabled and the node id passes {@see MeshService::validNodeId()}). The node id is only what the
 * device SAYS: the server has no way to ask MeshCentral who owns it, so a report alone never creates a mapping.
 *  1. The node id is already mapped to ANOTHER live device: refused. The device that CLAIMS it is flagged `conflict` (naming the other device when it is in the
 *     same client), an audit row is written once and `rmm.mesh.node_conflict` is published. Nothing is moved.
 *  2. The node id is mapped to a retired or revoked device: it moves ONLY to a device of the same client and asset that an ADMINISTRATOR linked to that asset
 *     (`match_reason` `approved_by_<user>`: a link made by matching a self-reported serial or MAC is not enough), audited. A device of the same client and asset
 *     whose link was automatic is flagged `needs_approval`; any other device is flagged `conflict`: a retired device's node is never handed to a stranger.
 *  3. The device is already mapped to the same node: nothing changes. This comes BEFORE the "another live device reports it" test (rc.38), so a device that
 *     merely reports a node some other device holds can flag itself, never the device that holds it.
 *  3b. Another live device reports the same, unmapped node: both are flagged `conflict`.
 *  4. The device is mapped to a different node BY HAND: kept, flagged `kept_manual`, unless the `mesh_auto_map_overwrite` setting is on.
 *  5. Anything else (a node nobody has approved): NOT mapped. The device is flagged `needs_approval` and an audit row is written once; an administrator checks
 *     the node in MeshCentral and maps it on the device page (the same action as a manual mapping).
 *
 * Audit rows and `rmm.mesh.*` events caused by a device's own reports are limited to {@see self::EVENTS_PER_DAY} a day per device (security review RC36 L3): a device
 * that reports a new random node id at every check-in changes its stored state every time but writes at most that many rows; the first row refused each day is
 * itself audited once ("Mesh Events Suppressed").
 *
 * @api
 */
final class MeshAgentService
{
    public const MAP_MAPPED = 'mapped';
    public const MAP_CONFLICT = 'conflict';
    public const MAP_KEPT_MANUAL = 'kept_manual';
    /** @internal */
    public const MAP_NEEDS_APPROVAL = 'needs_approval';
    public const MAX_VERSION = 60;
    public const MAX_ERROR = 300;
    /** @internal audit rows plus events one device may cause through its Mesh reports in a UTC day */
    public const EVENTS_PER_DAY = 12;
    private const BUDGET = 'mesh_events';
    /** @internal how long after the Mesh install was queued a reported node may still be mapped by it (a later report waits for a person) */
    private const AFTER_INSTALL_WINDOW_S = 86400;

    private readonly DailyBudget $budget;

    public function __construct(
        private readonly Sql $sql,
        private readonly RmmSettings $settings,
        private readonly MeshAgentSettings $meshSettings,
        private readonly DeviceRepository $devices,
        private readonly RmmAuditInterface $audit,
        private readonly ?RmmEventPublisher $events = null,
        /** @var (\Closure(int,int):bool)|null whether a user may map a Mesh node of devices of a client (null: nobody, so the linked approval never maps) */
        private readonly ?\Closure $approverMay = null,
    ) {
        $this->budget = new DailyBudget($sql);
    }

    /**
     * True when this device may still cause an audit row and an event today; the first refusal of the day is audited once.
     *
     * @param array<string,mixed> $dev
     */
    private function mayRecord(array $dev): bool
    {
        $id = (int) $dev['device_id'];
        if ($this->budget->charge(self::BUDGET, $id, 1, 0, self::EVENTS_PER_DAY, PHP_INT_MAX)) {
            return true;
        }
        if ($this->budget->firstRefusalToday(self::BUDGET, $id)) {
            $this->audit->record('Mesh Events Suppressed', "Device $id reported its MeshCentral agent more than " . self::EVENTS_PER_DAY . ' times today; further Mesh audit rows and events for it are skipped until tomorrow (its state is still kept)', (int) $dev['client_id'], (int) ($dev['asset_id'] ?? 0));
        }

        return false;
    }

    // ---------------------------------------------------------------- the installer side

    /**
     * Why an installer cannot ask for the Mesh agent right now, or null when it can: Mesh must be enabled, the address an https:// one and the device
     * group id set.
     */
    public function installRefusal(): ?string
    {
        $cfg = $this->settings->get();
        if ((int) $cfg['mesh_enabled'] !== 1) {
            return 'MeshCentral is not switched on. Turn it on in the MeshCentral settings first.';
        }
        $url = MeshService::normalizeUrlWith((string) $cfg['mesh_url'], false);
        if ($url === null) {
            return 'The MeshCentral address must be set and start with https:// before the agent can be installed from it.';
        }
        if ($this->meshSettings->get()['group_id'] === '') {
            return 'Set the MeshCentral device group id (the group the devices join) in the MeshCentral settings first.';
        }

        return null;
    }

    /**
     * The `mesh` member of the installer payload: the source the agent installs from. Null when {@see installRefusal()} says no.
     *
     * @return array<string,mixed>|null
     */
    public function installBlock(): ?array
    {
        if ($this->installRefusal() !== null) {
            return null;
        }
        $cfg = $this->settings->get();
        $m = $this->meshSettings->get();
        $t = $this->meshSettings->effectiveTables();
        $block = ['url' => (string) MeshService::normalizeUrlWith((string) $cfg['mesh_url'], false), 'meshid' => $m['group_id_url']];
        if ($m['server_cert_pin'] !== '') {
            $block['pin'] = $m['server_cert_pin'];
        }
        $block['agent_ids'] = $t['agent_ids'];
        $block['install_args'] = $t['install_args'];

        return $block;
    }

    /**
     * The parameters of a pushed `mesh_install` job: the SAME source the stamped installer's Mesh block carries (address, device group id in MeshCentral's URL form, optional
     * pin, the agent-id and install-argument tables), taken from the stored settings at the moment the job is created and from nowhere else, so a caller can add nothing.
     * The two tables are JSON text because a job parameter is a scalar. Null when {@see installRefusal()} says no.
     *
     * @return array{url:string,meshid:string,pin?:string,agent_ids:string,install_args:string,force:bool}|null
     */
    public function jobParams(bool $force = false): ?array
    {
        $b = $this->installBlock();
        if ($b === null) {
            return null;
        }
        $out = ['url' => (string) $b['url'], 'meshid' => (string) $b['meshid']];
        if (isset($b['pin'])) {
            $out['pin'] = (string) $b['pin'];
        }
        $out['agent_ids'] = json_encode($b['agent_ids'], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $out['install_args'] = json_encode($b['install_args'], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $out['force'] = $force;

        return $out;
    }

    // ---------------------------------------------------------------- the device side

    /**
     * What the device last reported, or null.
     *
     * @return array{installed:bool,version:?string,node_id:?string,error:?string,map_state:?string,conflict_device_id:?int,first_installed_at:?string,reported_at:?string}|null
     */
    public function stateFor(int $deviceId): ?array
    {
        $r = $this->sql->one('SELECT * FROM endpoint_agent_mesh_agents WHERE device_id = ?', [$deviceId]);
        if ($r === null) {
            return null;
        }
        // The other device is named only when it belongs to the same client: a conflict across clients is flagged ("conflict") without naming a device the
        // viewer may not be allowed to see (the audit log, an administrator-only record, has the id).
        $conflict = null;
        if ($r['conflict_device_id'] !== null) {
            $theirs = $this->sql->val('SELECT client_id FROM endpoint_agent_devices WHERE device_id = ?', [$r['conflict_device_id']]);
            $mine = $this->sql->val('SELECT client_id FROM endpoint_agent_devices WHERE device_id = ?', [$deviceId]);
            $conflict = $theirs !== null && $mine !== null && (int) $theirs === (int) $mine ? (int) $r['conflict_device_id'] : null;
        }

        return ['installed' => (int) $r['installed'] === 1, 'version' => (string) $r['version'] === '' ? null : (string) $r['version'], 'node_id' => (string) $r['node_id'] === '' ? null : (MeshNodeId::canonical((string) $r['node_id']) ?? (string) $r['node_id']),
            'error' => (string) $r['error'] === '' ? null : (string) $r['error'], 'map_state' => (string) $r['map_state'] === '' ? null : (string) $r['map_state'], 'conflict_device_id' => $conflict,
            'first_installed_at' => Sql::iso($r['first_installed_at'] === null ? null : (string) $r['first_installed_at']), 'reported_at' => Sql::iso((string) $r['reported_at'])];
    }

    /**
     * Take one `mesh_agent` report. NEVER throws for bad input (an announcement can never fail a check-in): anything unusable is ignored.
     *
     * @param array<string,mixed> $dev the device row
     */
    public function report(array $dev, mixed $raw): void
    {
        if (!is_array($raw) || ($raw !== [] && array_is_list($raw)) || !array_key_exists('installed', $raw)) {
            return;
        }
        $installed = $raw['installed'];
        if (!is_bool($installed) && $installed !== 0 && $installed !== 1) {
            return;
        }
        $installed = (bool) $installed;
        $deviceId = (int) $dev['device_id'];
        $version = DeviceValidator::cleanText($raw['version'] ?? null, self::MAX_VERSION) ?? '';
        $error = $installed ? '' : (DeviceValidator::cleanText($raw['error'] ?? null, self::MAX_ERROR) ?? '');
        $node = is_string($raw['node_id'] ?? null) ? (MeshNodeId::canonical($raw['node_id']) ?? '') : '';   // hex and base64 spellings of one node are stored as the same canonical id
        if (!$installed) {
            $node = '';
        }
        $now = $this->sql->utcNow();
        $old = $this->sql->one('SELECT * FROM endpoint_agent_mesh_agents WHERE device_id = ?', [$deviceId]);
        $wasInstalled = $old !== null && (int) $old['installed'] === 1;
        $same = $old !== null && $wasInstalled === $installed && (string) $old['version'] === $version && (string) $old['node_id'] === $node && (string) $old['error'] === $error;
        if ($old === null) {
            $this->sql->run('INSERT INTO endpoint_agent_mesh_agents (device_id, installed, version, node_id, error, map_state, first_installed_at, reported_at, changed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$deviceId, (int) $installed, $version, $node, $error, '', $installed ? $now : null, $now, $now]);
        } elseif ($same) {
            $this->sql->run('UPDATE endpoint_agent_mesh_agents SET reported_at = ? WHERE device_id = ?', [$now, $deviceId]);
        } else {
            $this->sql->run('UPDATE endpoint_agent_mesh_agents SET installed = ?, version = ?, node_id = ?, error = ?, first_installed_at = COALESCE(first_installed_at, ?), reported_at = ?, changed_at = ? WHERE device_id = ?',
                [(int) $installed, $version, $node, $error, $installed ? $now : null, $now, $now, $deviceId]);
        }
        if ($installed && !$wasInstalled) {
            if ($this->mayRecord($dev)) {
                $this->audit->record('Mesh Agent Installed', "The MeshCentral agent is installed on device $deviceId" . ($version !== '' ? " (version $version)" : ''), (int) $dev['client_id'], (int) ($dev['asset_id'] ?? 0));
                $this->events?->emit(RmmEvent::MESH_AGENT_INSTALLED, $dev, ['version' => $version === '' ? null : $version, 'node_id' => $node === '' ? null : $node]);
            }
        } elseif (!$installed && $error !== '' && ($old === null || (string) $old['error'] !== $error)) {
            if ($this->mayRecord($dev)) {
                $this->audit->record('Mesh Agent Install Failed', "The MeshCentral agent could not be installed on device $deviceId: $error", (int) $dev['client_id'], (int) ($dev['asset_id'] ?? 0));
            }
        }
        if ($node !== '' && (int) $this->settings->get()['mesh_enabled'] === 1) {
            $this->mapNode($dev, $node, $old);
        } elseif ($old !== null && (string) $old['map_state'] !== '' && $node === '') {
            $this->sql->run("UPDATE endpoint_agent_mesh_agents SET map_state = '', conflict_device_id = NULL WHERE device_id = ?", [$deviceId]);
        }
    }

    /**
     * A node id found in the older inventory member (`mesh_node_id`). It goes through the same rules as a `mesh_agent` report but writes no Mesh agent
     * row: it can only confirm a node the server already trusts for this device, or move one from a retired device of the same asset; anything else
     * is ignored (the `mesh_agent` report is where a claim that needs approval is recorded and audited).
     *
     * @internal called by the check-in service
     * @param array<string,mixed> $dev the device row
     */
    public function claimFromInventory(array $dev, string $nodeId): void
    {
        $node = MeshNodeId::canonical($nodeId);
        if ($node === null || (int) $this->settings->get()['mesh_enabled'] !== 1) {
            return;
        }
        $d = $this->decide($dev, $node);
        if ($d['action'] === 'move') {
            $this->apply($dev, $node, $d);
        }
    }

    /**
     * What a claim of `$node` by the device would be decided as right now, for the callers that map a node on evidence other than the device's own report (the
     * administrator approval of the node the device reported, the verification against MeshCentral). Nothing is written. `action` is `same`, `kept_manual`, `conflict`,
     * `move` or `needs_approval`; only `needs_approval` (and, for an administrator, `move`) may be mapped, a `conflict` never.
     *
     * @internal
     * @param array<string,mixed> $dev
     * @return array{action:string,other:?array<string,mixed>,mine:?array<string,mixed>,conflict_with:?int,why:string,conflict_client:?int}
     */
    public function claimDecision(array $dev, string $node): array
    {
        return $this->decide($dev, $node);
    }

    /**
     * Record that the node the device reported is now mapped (after an approval or a verification), so the device no longer shows `needs_approval`.
     *
     * @internal
     */
    public function markMapped(int $deviceId): void
    {
        $this->sql->run('UPDATE endpoint_agent_mesh_agents SET map_state = ?, conflict_device_id = NULL WHERE device_id = ?', [self::MAP_MAPPED, $deviceId]);
    }

    /**
     * Decide what a claim of `$node` by the device may do. Nothing is written here.
     *
     * action: `same` (already mapped to this device), `kept_manual`, `conflict`, `move` (the node was approved for a retired device of the SAME client and
     * asset: the machine was re-enrolled), `needs_approval` (nothing proves the device owns the node: an administrator has to map it).
     *
     * @param array<string,mixed> $dev
     * @return array{action:string,other:?array<string,mixed>,mine:?array<string,mixed>,conflict_with:?int,why:string,conflict_client:?int}
     */
    private function decide(array $dev, string $node): array
    {
        $deviceId = (int) $dev['device_id'];
        $spellings = MeshNodeId::spellings($node) ?: [$node];   // rows written before ids were normalised may still be in the hex spelling
        $in = implode(',', array_fill(0, count($spellings), '?'));
        $other = $this->sql->one('SELECT m.device_id, d.client_id, d.asset_id, d.revoked_at, d.retired_at FROM endpoint_agent_mesh_nodes m JOIN endpoint_agent_devices d ON d.device_id = m.device_id
            WHERE m.mesh_node_id IN (' . $in . ') AND m.device_id <> ? ORDER BY (d.revoked_at IS NULL AND d.retired_at IS NULL) DESC, m.device_id LIMIT 1', [...$spellings, $deviceId]);
        $mine = $this->sql->one('SELECT mesh_node_id, source FROM endpoint_agent_mesh_nodes WHERE device_id = ?', [$deviceId]);
        $res = static fn (string $action, ?int $with = null, string $why = '', ?int $withClient = null): array => ['action' => $action, 'other' => $other, 'mine' => $mine, 'conflict_with' => $with, 'why' => $why, 'conflict_client' => $withClient];

        if ($other !== null && $other['revoked_at'] === null && $other['retired_at'] === null) {
            return $res('conflict', (int) $other['device_id'], 'already mapped to device ' . (int) $other['device_id'], (int) $other['client_id']);
        }
        if ($other !== null) {
            // Bound to a retired or revoked device. It is released only to the re-enrolled machine of the SAME client and asset (an administrator linked the new
            // device to the old one's asset); a node is never taken from a retired device of another client, or of an unrelated asset.
            $sameMachine = (int) $other['client_id'] === (int) $dev['client_id'] && (int) ($dev['asset_id'] ?? 0) !== 0 && (int) $other['asset_id'] === (int) $dev['asset_id'];
            if (!$sameMachine) {
                return $res('conflict', (int) $other['device_id'], 'still bound to retired device ' . (int) $other['device_id'] . ' (not the same client and asset)', (int) $other['client_id']);
            }
            // rc.38 (RC36 L4): the asset link must be one an administrator made. A link made by matching a serial or MAC the device REPORTED about itself proves
            // nothing, so that device only gets in line for approval.
            return str_starts_with((string) ($dev['match_reason'] ?? ''), 'approved_by_') ? $res('move') : $res('needs_approval', null, 'the asset link was made from a serial or MAC the device reported, not by an administrator');
        }
        // Already mapped to this very node: that is the end of it, whatever any other device says (rc.38, RC36 L3: a rival's report must not flag the holder).
        if ($mine !== null && (MeshNodeId::canonical((string) $mine['mesh_node_id']) ?? (string) $mine['mesh_node_id']) === $node) {
            return $res('same');
        }
        $rival = $this->sql->one('SELECT a.device_id, d.client_id FROM endpoint_agent_mesh_agents a JOIN endpoint_agent_devices d ON d.device_id = a.device_id
            WHERE a.installed = 1 AND a.node_id IN (' . $in . ') AND a.device_id <> ? AND d.revoked_at IS NULL AND d.retired_at IS NULL ORDER BY a.device_id LIMIT 1', [...$spellings, $deviceId]);
        if ($rival !== null) {
            return $res('conflict', (int) $rival['device_id'], 'also reported by device ' . (int) $rival['device_id'], (int) $rival['client_id']);
        }
        if ($mine !== null && !in_array((string) $mine['source'], ['agent', 'verified'], true) && !$this->meshSettings->get()['auto_map_overwrite']) {
            return $res('kept_manual');
        }

        return $res('needs_approval');
    }

    /**
     * Carry out a decision that moves or maps a node.
     *
     * @param array<string,mixed> $dev
     * @param array{action:string,other:?array<string,mixed>,mine:?array<string,mixed>,conflict_with:?int,why:string,conflict_client:?int} $d
     */
    private function apply(array $dev, string $node, array $d): void
    {
        $deviceId = (int) $dev['device_id'];
        $client = (int) $dev['client_id'];
        $asset = (int) ($dev['asset_id'] ?? 0);
        if ($d['other'] !== null) {   // the old owner is retired or revoked and is the same machine: the node moves
            $this->devices->setMeshNode((int) $d['other']['device_id'], null, 0);
            $this->audit->record('Mesh Node Moved', "MeshCentral node $node moved from retired device {$d['other']['device_id']} to device $deviceId (same client and asset)", $client, $asset);
        }
        $this->devices->setMeshNode($deviceId, $node, 0, 'agent');
        $this->audit->record('Mesh Node Mapped', "MeshCentral node $node mapped to device $deviceId automatically (it was already approved for the retired device of the same asset)", $client, $asset);
    }

    /**
     * @param array<string,mixed> $dev
     * @param array<string,mixed>|null $old the Mesh agent row before this report
     */
    private function mapNode(array $dev, string $node, ?array $old): void
    {
        $deviceId = (int) $dev['device_id'];
        $client = (int) $dev['client_id'];
        $asset = (int) ($dev['asset_id'] ?? 0);
        $prevState = (string) ($old['map_state'] ?? '');
        $prevNode = (string) ($old['node_id'] ?? '');
        $prevConflict = isset($old['conflict_device_id']) ? (int) $old['conflict_device_id'] : null;
        $conflictWith = null;
        $d = $this->decide($dev, $node);

        switch ($d['action']) {
            case 'conflict':
                $state = self::MAP_CONFLICT;
                $conflictWith = $d['conflict_with'];
                if (($prevState !== self::MAP_CONFLICT || $prevNode !== $node || $prevConflict !== $conflictWith) && $this->mayRecord($dev)) {
                    $this->audit->record('Mesh Node Conflict', "Device $deviceId reported MeshCentral node $node, which is {$d['why']}. Not mapped: check which machine really owns the node.", $client, $asset);
                    // the event reaches the claimant's client: it never names a device of another client (the audit row, an administrator record, has the id)
                    $this->events?->emit(RmmEvent::MESH_NODE_CONFLICT, $dev, ['node_id' => $node, 'other_device_id' => ($d['conflict_client'] === null || $d['conflict_client'] === $client) ? $conflictWith : null]);
                }
                break;
            case 'same':
                $state = self::MAP_MAPPED;
                break;
            case 'kept_manual':
                $state = self::MAP_KEPT_MANUAL;
                if (($prevState !== self::MAP_KEPT_MANUAL || $prevNode !== $node) && $this->mayRecord($dev)) {
                    $this->audit->record('Mesh Node Differs', "Device $deviceId reported MeshCentral node $node but is mapped by hand to {$d['mine']['mesh_node_id']}. The manual mapping was kept (turn on the automatic overwrite to replace it).", $client, $asset);
                }
                break;
            case 'move':
                $this->apply($dev, $node, $d);
                $state = self::MAP_MAPPED;
                break;
            default:   // needs_approval: the device says it owns the node, nothing proves it
                if ($this->mapAfterInstall($dev, $node)) {
                    $state = self::MAP_MAPPED;
                    break;
                }
                $state = self::MAP_NEEDS_APPROVAL;
                if (($prevState !== self::MAP_NEEDS_APPROVAL || $prevNode !== $node) && $this->mayRecord($dev)) {
                    $this->audit->record('Mesh Node Needs Approval', "Device $deviceId reported MeshCentral node $node. It was not mapped because nothing proves the device owns that node: an administrator must check it in MeshCentral and map it on the device page.", $client, $asset);
                }
        }
        if ($state !== $prevState || $prevConflict !== $conflictWith) {
            $this->sql->run('UPDATE endpoint_agent_mesh_agents SET map_state = ?, conflict_device_id = ? WHERE device_id = ?', [$state, $conflictWith, $deviceId]);
        }
    }

    // ---------------------------------------------------------------- one approval for the device and its own Mesh node

    /**
     * A person has just approved this device (it is `linked` now): approve the Mesh node THE DEVICE ITSELF REPORTED together with it, exactly as that person mapping it by hand
     * would (same storage, `updated_by` the approver, audit row `Mesh Node Mapped` with a note). Only the device's own pending claim qualifies: the stored Mesh state must be
     * `needs_approval`, the decision re-made now must still be `needs_approval` (a `conflict`, a `kept_manual` node, a node already mapped, a node of a retired device are all
     * left exactly as they are), the approver must be a person (`$userId > 0`) who may map nodes of the device's client, and Mesh must be on. Anything else maps nothing.
     * Idempotent. NEVER throws: a failure is audited and returned as a warning, the device approval stands.
     *
     * @return array{mesh_approved:bool,mesh_note:string}
     */
    public function approveWithDevice(int $deviceId, int $userId): array
    {
        $none = static fn (string $note = ''): array => ['mesh_approved' => false, 'mesh_note' => $note];
        try {
            $dev = $this->devices->find($deviceId);
            $row = $this->sql->one('SELECT installed, node_id, map_state FROM endpoint_agent_mesh_agents WHERE device_id = ?', [$deviceId]);
            if ($dev === null || $row === null || (string) $row['map_state'] !== self::MAP_NEEDS_APPROVAL || (int) $row['installed'] !== 1 || (string) $row['node_id'] === '') {
                return $none();
            }
            $client = (int) $dev['client_id'];
            $asset = (int) ($dev['asset_id'] ?? 0);
            if ($userId < 1 || (int) $this->settings->get()['mesh_enabled'] !== 1 || (string) $dev['link_state'] !== 'linked' || $dev['revoked_at'] !== null || $dev['retired_at'] !== null) {
                return $none();
            }
            if ($this->approverMay === null || !($this->approverMay)($userId, $client)) {
                return $none('The Mesh node was not approved with the device: the approver may not map Mesh nodes. It still needs approval.');
            }
            $node = MeshNodeId::canonical((string) $row['node_id']);
            if ($node === null || $this->decide($dev, $node)['action'] !== 'needs_approval') {
                return $none('The device was approved; its Mesh node was left as it is (it is held by another device or differs from a node mapped by hand).');
            }
            if (!$this->devices->setMeshNode($deviceId, $node, $userId)) {
                return $none();
            }
            $this->markMapped($deviceId);
            $this->audit->record('Mesh Node Mapped', "User $userId set the MeshCentral node for device $deviceId (MeshCentral node $node, which the device reported itself, was approved together with the device)", $client, $asset);

            return ['mesh_approved' => true, 'mesh_note' => 'Approved together with its Mesh node.'];
        } catch (\Throwable $e) {
            error_log('endpoint agent: approving the Mesh node with the device failed: ' . get_class($e));
            try {
                $this->audit->record('Mesh Node Approval Failed', "Device $deviceId was approved by user $userId but its reported MeshCentral node could not be approved with it; it still needs approval", 0, 0);
            } catch (\Throwable) {
            }

            return $none('The device was approved, but its Mesh node could not be approved with it. Approve the node separately.');
        }
    }

    /**
     * The Mesh install was queued by the server after a PERSON approved the device (`match_reason` `approved_by_<user>`, a plan row with a live job), and the device now reports
     * the node: map it without a second approval, but only as `needs_approval` (never over a `conflict` or a node kept by hand: the caller has already decided that) and only
     * while the approver still may map nodes of the client. Fails closed.
     *
     * @param array<string,mixed> $dev
     */
    private function mapAfterInstall(array $dev, string $node): bool
    {
        try {
            $deviceId = (int) $dev['device_id'];
            if ((string) $dev['link_state'] !== 'linked' || $dev['revoked_at'] !== null || $dev['retired_at'] !== null || !preg_match('/^approved_by_([1-9][0-9]*)$/D', (string) ($dev['match_reason'] ?? ''), $m)) {
                return false;
            }
            $userId = (int) $m[1];
            if ($this->approverMay === null || !($this->approverMay)($userId, (int) $dev['client_id'])) {
                return false;
            }
            $plan = $this->sql->one('SELECT state, job_id, updated_at FROM rmm_mesh_after_approval WHERE device_id = ?', [$deviceId]);
            if ($plan === null || (string) $plan['state'] !== 'queued' || (string) $plan['job_id'] === '' || (string) $plan['updated_at'] <= $this->sql->utcAt(-self::AFTER_INSTALL_WINDOW_S)) {
                return false;   // no plan, already used, or the install was queued too long ago to tie a new node to it
            }
            $job = $this->sql->val('SELECT state FROM endpoint_agent_jobs WHERE job_id = ? AND device_id = ?', [(string) $plan['job_id'], $deviceId]);
            if ((string) $job !== 'succeeded') {   // the install must have finished: a node reported while it is still queued or running is not tied to it
                return false;
            }
            // One node, once: the plan is consumed first (atomically), so a node an administrator removes later, or a second claim, is never mapped silently again.
            if ($this->sql->run("UPDATE rmm_mesh_after_approval SET state = 'mapped', reason = 'the reported node was mapped', updated_at = ? WHERE device_id = ? AND state = 'queued'", [$this->sql->utcNow(), $deviceId]) !== 1) {
                return false;
            }
            if (!$this->devices->setMeshNode($deviceId, $node, $userId)) {
                $this->sql->run("UPDATE rmm_mesh_after_approval SET state = 'queued', reason = '' WHERE device_id = ? AND state = 'mapped'", [$deviceId]);

                return false;
            }
            $this->audit->record('Mesh Node Mapped', "MeshCentral node $node mapped to device $deviceId without a second approval (user $userId approved the device and the Mesh install was queued after that approval)", (int) $dev['client_id'], (int) ($dev['asset_id'] ?? 0));

            return true;
        } catch (\Throwable) {
            return false;
        }
    }
}
