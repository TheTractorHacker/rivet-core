<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Mesh\MeshAgentService;
use RivetCore\Tests\Support\RemoteTestCase;
use RivetCore\Tests\Support\RmmHarness;

/**
 * One approval for a device and its own Mesh node, in both directions: approving a pending device also approves the node it reported, approving that node also approves the
 * device. Never for a conflict, a node kept by hand, a non-person approver, a device matched automatically, or an approver without the right.
 */
final class MeshApprovalTogetherTest extends RemoteTestCase
{
    private const GROUP = '4a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9';
    private const NODE_A = 'node//AbCdEfGhIjKlMnOpQrStUvWxYz0123456789@$AbCdEfGhIjKlMnOpQrStUvWxYz01';
    private const NODE_B = 'node//ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210@$ZyXwVuTsRqPoNmLkJiHgFeDcBa98';
    private const NODE_C = 'node//QqWwEeRrTtYyUuIiOoPpAaSsDdFfGgHhJjKkLlZzXxCcVvBbNnMm0123456789@$a';

    protected function makeHarness(): RmmHarness
    {
        $this->transferDir = sys_get_temp_dir() . '/rmm_xfer_' . bin2hex(random_bytes(4));
        $viewer = [RmmAbility::DEVICE_VIEW];

        return new RmmHarness(null, null, ['allow_linux' => true, 'transfer_dir' => $this->transferDir, 'allow_insecure_http' => true], false, null,
            new \RivetCore\Tests\Support\AllowUsersPolicy([1 => true, 10 => $viewer, 12 => [RmmAbility::DEVICE_VIEW, RmmAbility::DEVICE_MANAGE]]),
            new \RivetCore\Webhooks\UrlPolicy(true));
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->h->module->settings()->set(['service_url' => 'https://rmm.example.test', 'mesh_enabled' => 1, 'mesh_url' => 'https://mesh.example.com']);
        $this->h->tenancy->restrictUser(12, [$this->h->clientA]);
        $this->h->tenancy->restrictUser(10, [$this->h->clientA]);
    }

    /** @return array{0:int,1:string} a PENDING device (no asset matches it) */
    private function pending(string $name, ?string $enrollToken = null): array
    {
        [$c, , $j] = $this->h->enroll($enrollToken ?? $this->h->token(), $this->h::device(['serial' => "SER-$name", 'hostname' => $name]));
        $this->assertSame(201, $c);
        $this->assertSame('pending_approval', $j['status']);

        return [(int) $j['device_id'], (string) $j['device_token']];
    }

    private function meshReport(string $token, ?string $node): void
    {
        [$c] = $this->h->checkin($token, ['mesh_agent' => ['installed' => true] + ($node === null ? [] : ['node_id' => $node])]);
        $this->assertSame(200, $c);
    }

    private function mapState(int $dev): ?string
    {
        return $this->h->module->meshAgents()->stateFor($dev)['map_state'] ?? null;
    }

    /** @return array<string,mixed>|null */
    private function mapped(int $dev): ?array
    {
        return $this->h->rows("SELECT * FROM endpoint_agent_mesh_nodes WHERE device_id=$dev")[0] ?? null;
    }

    private function audits(string $action): int
    {
        return count(array_filter($this->h->audit->records(), static fn (array $r): bool => $r['action'] === $action));
    }

    private function linkState(int $dev): string
    {
        return (string) $this->h->one("SELECT link_state FROM endpoint_agent_devices WHERE device_id=$dev");
    }

    private function approveDevice(int $dev, int $user = 1): \RivetCore\Rmm\Technician\ActionResult
    {
        return $this->h->module->technician()->resolvePending($this->h->principal($user), $dev, 'create_asset');
    }

    // ------------------------------------------------------------------ device approved => node approved

    public function testApprovingTheDeviceApprovesItsReportedNode(): void
    {
        [$d, $t] = $this->pending('P1');
        $this->meshReport($t, self::NODE_A);
        $this->assertSame(MeshAgentService::MAP_NEEDS_APPROVAL, $this->mapState($d));
        $this->assertNull($this->mapped($d));

        $r = $this->approveDevice($d);
        $this->assertTrue($r->ok);
        $this->assertTrue($r->data['mesh_approved']);
        $this->assertSame('Approved together with its Mesh node.', $r->data['mesh_note']);
        $this->assertSame('linked', $this->linkState($d));
        $m = $this->mapped($d);
        $this->assertNotNull($m);
        $this->assertSame('manual', $m['source']);
        $this->assertSame(1, (int) $m['updated_by']);
        $this->assertSame(MeshAgentService::MAP_MAPPED, $this->mapState($d));
        $this->assertStringContainsString('approved together with the device', json_encode($this->h->audit->records()));
        $this->assertSame(1, $this->audits('Mesh Node Mapped'));
        $this->assertSame(1, $this->audits('Approved'));
    }

    public function testApprovingTheDeviceTwiceOrReplayingTheCascadeDoesNothingMore(): void
    {
        [$d, $t] = $this->pending('P2');
        $this->meshReport($t, self::NODE_A);
        $this->assertTrue($this->approveDevice($d)->ok);
        $this->assertFalse($this->approveDevice($d)->ok, 'no longer pending');
        $this->assertSame(['mesh_approved' => false, 'mesh_note' => ''], $this->h->module->meshAgents()->approveWithDevice($d, 1));
        $this->assertSame(1, $this->audits('Mesh Node Mapped'));
        $this->assertSame(1, $this->audits('Approved'));
    }

    public function testAConflictStaysManual(): void
    {
        [$holder, $th] = $this->pending('H');
        $this->assertTrue($this->h->module->devices()->setMeshNode($holder, self::NODE_A, 1));
        $this->assertTrue($this->approveDevice($holder)->ok);
        [$d, $t] = $this->pending('P3');
        $this->meshReport($t, self::NODE_A);
        $this->assertSame(MeshAgentService::MAP_CONFLICT, $this->mapState($d));

        $r = $this->approveDevice($d);
        $this->assertTrue($r->ok);
        $this->assertFalse($r->data['mesh_approved']);
        $this->assertNull($this->mapped($d));
        $this->assertSame(MeshAgentService::MAP_CONFLICT, $this->mapState($d));
        $this->assertSame(self::NODE_A, $this->mapped($holder)['mesh_node_id'] ?? null);
    }

    public function testANodeMappedByHandToAnotherNodeIsKept(): void
    {
        [$d, $t] = $this->pending('P4');
        $this->assertTrue($this->h->module->devices()->setMeshNode($d, self::NODE_C, 1));
        $this->meshReport($t, self::NODE_A);
        $this->assertSame(MeshAgentService::MAP_KEPT_MANUAL, $this->mapState($d));

        $r = $this->approveDevice($d);
        $this->assertTrue($r->ok);
        $this->assertFalse($r->data['mesh_approved']);
        $this->assertSame(self::NODE_C, $this->mapped($d)['mesh_node_id']);
        $this->assertSame(MeshAgentService::MAP_KEPT_MANUAL, $this->mapState($d));
    }

    public function testASystemApprovalOrAnAutomaticMatchMapsNothing(): void
    {
        [$d, $t] = $this->pending('P5');
        $this->meshReport($t, self::NODE_A);
        $this->assertTrue($this->h->module->enrollment()->resolvePending($d, 'create_asset', null, 0)['ok'], 'approved by the system actor');
        $this->assertNull($this->mapped($d));
        $this->assertSame(MeshAgentService::MAP_NEEDS_APPROVAL, $this->mapState($d));

        // a device linked by an automatic serial match is not approved by a person either
        $this->h->asset(['name' => 'AUTO', 'serial' => 'SER-AUTO', 'client_id' => $this->h->clientA]);
        [, , $j] = $this->h->enroll($this->h->token(), $this->h::device(['serial' => 'SER-AUTO', 'hostname' => 'AUTO']));
        $this->assertSame('linked', $j['status']);
        $this->meshReport((string) $j['device_token'], self::NODE_B);
        $this->assertNull($this->mapped((int) $j['device_id']));
        $this->assertSame(MeshAgentService::MAP_NEEDS_APPROVAL, $this->mapState((int) $j['device_id']));
        $this->assertSame(['mesh_approved' => false, 'mesh_note' => ''], $this->h->module->meshAgents()->approveWithDevice((int) $j['device_id'], 0));
    }

    public function testAnApproverWithoutTheMeshRightApprovesOnlyTheDevice(): void
    {
        [$d, $t] = $this->pending('P6');
        $this->meshReport($t, self::NODE_A);
        // an edition may call the enrollment service for a user it has authorised itself; user 10 may only view devices
        $r = $this->h->module->enrollment()->resolvePending($d, 'create_asset', null, 10);
        $this->assertTrue($r['ok']);
        $this->assertFalse($r['mesh_approved']);
        $this->assertStringContainsString('may not map', $r['mesh_note']);
        $this->assertSame('linked', $this->linkState($d));
        $this->assertNull($this->mapped($d));
        $this->assertSame(MeshAgentService::MAP_NEEDS_APPROVAL, $this->mapState($d));
    }

    public function testAMeshOffInstallMapsNothing(): void
    {
        [$d, $t] = $this->pending('P7');
        $this->meshReport($t, self::NODE_A);
        $this->h->module->settings()->set(['mesh_enabled' => 0]);
        $this->assertTrue($this->approveDevice($d)->ok);
        $this->assertNull($this->mapped($d));
    }

    // ------------------------------------------------------------------ node approved => device approved

    public function testApprovingTheNodeApprovesAPendingDevice(): void
    {
        [$d, $t] = $this->pending('Q1');
        $this->meshReport($t, self::NODE_A);
        $r = $this->h->module->technician()->approveMeshNodes($this->h->principal(1), [$d]);
        $this->assertTrue($r->ok);
        $row = $r->data['results'][0];
        $this->assertSame('changed', $row['result']);
        $this->assertTrue($row['device_approved']);
        $this->assertTrue($row['mesh_approved']);
        $this->assertSame('linked', $this->linkState($d));
        $this->assertSame('approved_by_1', (string) $this->h->one("SELECT match_reason FROM endpoint_agent_devices WHERE device_id=$d"));
        $this->assertSame(self::NODE_A, $this->mapped($d)['mesh_node_id']);
        $this->assertSame(MeshAgentService::MAP_MAPPED, $this->mapState($d));
        $this->assertSame(1, $this->audits('Approved'));
        $this->assertSame(1, $this->audits('Mesh Node Approved'));
        $this->assertSame(1, $this->audits('Mesh Node Mapped'), 'the cascade back into the node found it already mapped');
    }

    public function testWithoutTheDeviceRightNeitherHalfHappens(): void
    {
        [$d, $t] = $this->pending('Q2');
        $this->meshReport($t, self::NODE_A);
        $r = $this->h->module->technician()->approveMeshNodes($this->h->principal(10), [$d]);
        $this->assertFalse($r->ok);
        $this->assertSame(403, $r->http);
        $this->assertSame('pending_approval', $this->linkState($d));
        $this->assertNull($this->mapped($d));
        $this->assertSame(MeshAgentService::MAP_NEEDS_APPROVAL, $this->mapState($d));
    }

    public function testApprovingTheNodeOfAnApprovedDeviceHasNoSecondApproval(): void
    {
        $this->h->asset(['name' => 'LK', 'serial' => 'SER-LK', 'client_id' => $this->h->clientA]);
        [, , $j] = $this->h->enroll($this->h->token(), $this->h::device(['serial' => 'SER-LK', 'hostname' => 'LK']));
        $d = (int) $j['device_id'];
        $this->meshReport((string) $j['device_token'], self::NODE_A);
        $approved = $this->audits('Approved');
        $r = $this->h->module->technician()->approveMeshNodes($this->h->principal(1), [$d]);
        $row = $r->data['results'][0];
        $this->assertSame('changed', $row['result']);
        $this->assertArrayNotHasKey('device_approved', $row);
        $this->assertSame($approved, $this->audits('Approved'));
        // idempotent
        $r2 = $this->h->module->technician()->approveMeshNodes($this->h->principal(1), [$d]);
        $this->assertSame('skipped', $r2->data['results'][0]['result']);
        $this->assertSame(1, $this->audits('Mesh Node Approved'));
    }

    public function testAConflictNodeNeverApprovesThePendingDevice(): void
    {
        [$holder] = $this->pending('H2');
        $this->assertTrue($this->h->module->devices()->setMeshNode($holder, self::NODE_A, 1));
        $this->assertTrue($this->approveDevice($holder)->ok);
        [$d, $t] = $this->pending('Q3');
        $this->meshReport($t, self::NODE_A);
        $r = $this->h->module->technician()->approveMeshNodes($this->h->principal(1), [$d]);
        $this->assertSame('skipped', $r->data['results'][0]['result'], 'a conflict is not awaiting approval: it stays a manual decision');
        $this->assertSame('pending_approval', $this->linkState($d));
        $this->assertNull($this->mapped($d));
    }

    public function testADeviceWithAssetCandidatesStaysPendingWhenItsNodeIsApproved(): void
    {
        $this->h->asset(['name' => 'HOSTONLY', 'client_id' => $this->h->clientA]);
        [$d, $t] = $this->pending('HOSTONLY');
        $reason = (string) $this->h->one("SELECT match_reason FROM endpoint_agent_devices WHERE device_id=$d");
        $this->meshReport($t, self::NODE_A);
        $r = $this->h->module->technician()->approveMeshNodes($this->h->principal(1), [$d]);
        $row = $r->data['results'][0];
        $this->assertSame('changed', $row['result'], $reason);
        $this->assertSame('hostname_only', $reason);
        $this->assertFalse($row['device_approved']);
        $this->assertSame('pending_approval', $this->linkState($d), 'the person still chooses the asset');
        $this->assertStringContainsString('choose the asset', $row['device_note']);
        $this->assertSame(self::NODE_A, $this->mapped($d)['mesh_node_id'], 'the node approval stands');
    }

    // ------------------------------------------------------------------ the node is reported after an "install after approval"

    private function afterApprovalToken(): string
    {
        $this->h->publishBinary('1.0.0', 'amd64', 8192, true, null);
        $this->switchOn(['remote_tools']);
        $this->assertSame([], $this->h->module->meshAgentSettings()->update(['mesh_group_id' => self::GROUP], 1));
        $r = $this->h->module->installerService()->issue($this->h->clientA, 0, 'stable', 24, 20, 'aa', 'amd64', 1, 'Admin', true);
        $this->assertTrue($r['ok'], json_encode($r));

        return $r['token_plain'];
    }

    /** @return list<string> */
    private static function caps(): array
    {
        return ['job:collect', 'job:powershell', 'job:mesh_install', 'job:mesh_uninstall'];
    }

    public function testANodeReportedAfterThePersonApprovedTheDeviceIsMappedWithoutASecondApproval(): void
    {
        [$d, $t] = $this->pending('R1', $this->afterApprovalToken());
        $this->announce($t, self::caps());
        $this->assertTrue($this->approveDevice($d)->ok);
        $this->assertCount(1, $this->h->rows("SELECT * FROM endpoint_agent_jobs WHERE device_id=$d AND type='mesh_install'"));
        $this->assertNull($this->mapped($d));

        // Round 2: while the install job is still queued or running the node is not tied to it
        $this->meshReport($t, self::NODE_A);
        $this->assertNull($this->mapped($d));
        $this->h->q("UPDATE endpoint_agent_jobs SET state='succeeded' WHERE device_id=$d AND type='mesh_install'");
        $this->meshReport($t, self::NODE_A);
        $this->assertSame(self::NODE_A, $this->mapped($d)['mesh_node_id']);
        $this->assertSame(1, (int) $this->mapped($d)['updated_by']);
        $this->assertSame(MeshAgentService::MAP_MAPPED, $this->mapState($d));
        $this->assertStringContainsString('without a second approval', json_encode($this->h->audit->records()));
        $this->assertSame(1, $this->audits('Mesh Node Needs Approval'));   // the early report (job not finished) asked for approval once; the mapping did not add another
    }

    public function testTheLateNodeStaysManualWhenNotApprovedByAPersonOrWhenItIsAConflict(): void
    {
        // system approval: match_reason is not approved_by_<user>
        $enroll = $this->afterApprovalToken();
        [$d, $t] = $this->pending('R2', $enroll);
        $this->announce($t, self::caps());
        $this->assertTrue($this->h->module->enrollment()->resolvePending($d, 'create_asset', null, 0)['ok']);
        $this->meshReport($t, self::NODE_A);
        $this->assertNull($this->mapped($d));
        $this->assertSame(MeshAgentService::MAP_NEEDS_APPROVAL, $this->mapState($d));

        // an approver who may not map nodes
        [$e, $te] = $this->pending('R3', $enroll);
        $this->announce($te, self::caps());
        $this->assertTrue($this->h->module->enrollment()->resolvePending($e, 'create_asset', null, 10)['ok']);
        $this->meshReport($te, self::NODE_B);
        $this->assertNull($this->mapped($e));
        $this->assertSame(MeshAgentService::MAP_NEEDS_APPROVAL, $this->mapState($e));

        // a node another live device already holds
        [$f, $tf] = $this->pending('R4', $enroll);
        $this->announce($tf, self::caps());
        $this->assertTrue($this->approveDevice($f)->ok);
        $this->assertTrue($this->h->module->devices()->setMeshNode($d, self::NODE_C, 1));
        $this->meshReport($tf, self::NODE_C);
        $this->assertNull($this->mapped($f));
        $this->assertSame(MeshAgentService::MAP_CONFLICT, $this->mapState($f));
    }

    /** Red team 2026-12-06 (core-mesh Low): the install-after-approval plan maps ONE node, once, and only soon after the install was queued. */
    public function testThePlanIsConsumedByTheFirstMappingAndExpires(): void
    {
        $enroll = $this->afterApprovalToken();
        [$d, $t] = $this->pending('R5', $enroll);
        $this->announce($t, self::caps());
        $this->assertTrue($this->approveDevice($d)->ok);
        $this->h->q("UPDATE endpoint_agent_jobs SET state='succeeded' WHERE device_id=$d AND type='mesh_install'");
        $this->meshReport($t, self::NODE_A);
        $this->assertSame(self::NODE_A, $this->mapped($d)['mesh_node_id']);
        $this->assertSame('mapped', (string) $this->h->one("SELECT state FROM rmm_mesh_after_approval WHERE device_id=$d"), 'the plan is consumed');
        // an administrator removes the node; a later report of another node is not mapped silently
        $this->assertTrue($this->h->module->devices()->setMeshNode($d, null, 1));
        $this->meshReport($t, self::NODE_B);
        $this->assertNull($this->mapped($d));
        $this->assertSame(MeshAgentService::MAP_NEEDS_APPROVAL, $this->mapState($d));

        // a plan whose install was queued more than a day ago maps nothing
        [$e, $te] = $this->pending('R6', $enroll);
        $this->announce($te, self::caps());
        $this->assertTrue($this->approveDevice($e)->ok);
        $this->h->q("UPDATE endpoint_agent_jobs SET state='succeeded' WHERE device_id=$e AND type='mesh_install'");
        $this->h->q("UPDATE rmm_mesh_after_approval SET updated_at = '2000-01-01 00:00:00' WHERE device_id=$e");
        $this->meshReport($te, self::NODE_C);
        $this->assertNull($this->mapped($e));
        $this->assertSame(MeshAgentService::MAP_NEEDS_APPROVAL, $this->mapState($e));
    }
}
