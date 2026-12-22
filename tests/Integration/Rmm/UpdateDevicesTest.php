<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Read\AppDeviceSource;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\RmmHarness;
use RivetCore\Tests\Support\VulnTestCase;

/**
 * The computers behind a row of the fleet patch list and of the vulnerable software list: one shape, the access of the list each belongs to, paging, search,
 * sorting, and a bounded indexed query with 5000 devices.
 */
final class UpdateDevicesTest extends VulnTestCase
{
    private int $a1 = 0;
    private int $a2 = 0;
    private int $b1 = 0;
    private ?AppDeviceSource $wazuh = null;
    private string $installTag = '';

    protected function makeHarness(): RmmHarness
    {
        $abilities = [RmmAbility::DEVICE_VIEW, RmmAbility::SOFTWARE_VIEW, RmmAbility::PATCH_VIEW, \RivetCore\Security\SecurityAbility::VIEW];

        $wazuh = new class implements AppDeviceSource {
            /** @var list<array<string,mixed>> */
            public array $calls = [];

            public function states(): array
            {
                return ['available', 'no_fix'];
            }

            public function devices(?int $actorUserId, ?array $visibleClientIds, string $key, ?int $clientId, array $options): ?array
            {
                $this->calls[] = ['user' => $actorUserId, 'visible' => $visibleClientIds, 'key' => $key, 'client' => $clientId, 'limit' => $options['limit']];

                return $key === 'curl' ? ['total' => 1, 'items' => [['device_id' => 1, 'client_id' => 1, 'hostname' => 'w', 'asset_name' => null, 'version' => '8', 'target_version' => null, 'state' => 'no_fix', 'blocked_by' => null, 'last_seen_at' => null, 'last_checkin_at' => null]], 'data' => ['read_at' => 'x']] : null;
            }
        };
        $this->wazuh = $wazuh;

        return new RmmHarness(null, null, ['allow_linux' => true, 'app_device_sources' => ['wazuh' => $wazuh]], false, null, new AllowUsersPolicy([1 => true, 10 => $abilities, 12 => [RmmAbility::DEVICE_VIEW], 16 => $abilities]));
    }

    protected function tearDown(): void
    {
        if ($this->installTag !== '') {
            // the 5000 computers of the size test and everything that points at them
            $ids = "SELECT device_id FROM endpoint_agent_devices WHERE install_id LIKE '{$this->installTag}%'";
            $this->h->q("DELETE FROM rmm_patch_available WHERE device_id IN ($ids)");
            $this->h->q("DELETE FROM rmm_vuln_finding WHERE device_id IN ($ids)");
            $this->h->q("DELETE FROM endpoint_agent_devices WHERE install_id LIKE '{$this->installTag}%'");
            $this->installTag = '';
        }
        parent::tearDown();
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->switchOn(['inventory_software', 'vulnerability_scan', 'patching']);
        $this->a1 = $this->device('alpha', $this->h->clientA);
        $this->a2 = $this->device('bravo', $this->h->clientA);
        $this->b1 = $this->device('charlie', $this->h->clientB);
    }

    /** The three switches the wazuh kind needs. */
    private function securityOn(): void
    {
        $this->switchOn(['security_config', 'security_providers', 'wazuh']);
    }

    private function patch(int $device, int $client, string $id, string $status, array $more = []): void
    {
        $m = $more + ['reboot_required' => 0, 'current_version' => '', 'version' => '', 'seen' => '2026-12-01 10:00:00'];
        $this->h->q("INSERT INTO rmm_patch_available (device_id, client_id, update_id, title, kind, status, reboot_required, current_version, version, first_seen_at, last_seen_at)
            VALUES ($device, $client, '$id', 'T', 'security', '$status', {$m['reboot_required']}, '{$m['current_version']}', '{$m['version']}', '2026-11-01 00:00:00', '{$m['seen']}')");
    }

    private function finding(int $device, string $name, string $installed, ?string $fixed, string $advisory = 'ADV-1', string $status = 'open'): void
    {
        $fx = $fixed === null ? 'NULL' : "'$fixed'";
        $this->h->q("INSERT INTO rmm_vuln_finding (device_id, software_key, advisory_id, software_name, installed_version, fixed_version, severity, status, first_seen_at, last_seen_at)
            VALUES ($device, '" . sha1($name . $installed) . "', '$advisory', '$name', '$installed', $fx, 'high', '$status', '2026-12-01 00:00:00', '2026-12-02 03:04:05')");
    }

    /** @return array{0:int,1:array<string,mixed>} */
    private function get(array $seg, RmmPrincipal $who, array $q = []): array
    {
        [$c, $j] = $this->h->tech('GET', $seg, $who, null, $q);

        return [$c, $j];
    }

    public function testThePatchRowListsItsComputersWithTheStateOfTheUpdateOnEach(): void
    {
        $this->patch($this->a1, $this->h->clientA, 'KB1', 'available', ['version' => '2.0', 'current_version' => '1.0']);
        $this->patch($this->a2, $this->h->clientA, 'KB1', 'approved');
        $this->patch($this->b1, $this->h->clientB, 'KB1', 'failed');
        $this->h->q("UPDATE endpoint_agent_devices SET pending_reboot = 1 WHERE device_id = {$this->a1}");
        [$c, $j] = $this->get(['app_devices'], $this->admin, ['kind' => 'update', 'key' => 'KB1', 'state' => 'all']);
        $this->assertSame(200, $c);
        $this->assertSame(3, $j['total']);
        $this->assertSame(['alpha', 'bravo', 'charlie'], array_column($j['items'], 'hostname'));
        $this->assertSame(['available', 'scheduled', 'failed'], array_column($j['items'], 'state'));
        $this->assertSame(['update', 'KB1', ['rivet_patch'], true], [$j['data']['kind'], $j['data']['key'], $j['data']['sources'], $j['data']['can_install']]);
        $first = $j['items'][0];
        $this->assertSame([$this->a1, $this->h->clientA, '1.0', '2.0', '2026-12-01T10:00:00Z'], [$first['device_id'], $first['client_id'], $first['version'], $first['target_version'], $first['last_seen_at']]);
        $this->assertArrayHasKey('asset_name', $first);
        $this->assertArrayHasKey('last_checkin_at', $first);

        // installed: waiting for a restart only when the update needs one and the device still reports one pending
        $this->patch($this->a1, $this->h->clientA, 'KB2', 'installed', ['reboot_required' => 1]);
        $this->patch($this->a2, $this->h->clientA, 'KB2', 'installed', ['reboot_required' => 1]);
        $this->patch($this->b1, $this->h->clientB, 'KB2', 'installed');
        [, $j] = $this->get(['app_devices'], $this->admin, ['kind' => 'update', 'key' => 'KB2', 'state' => 'all']);
        $this->assertSame(['installed_pending_restart', 'installed', 'installed'], array_column($j['items'], 'state'));
        [, $j] = $this->get(['app_devices'], $this->admin, ['kind' => 'update', 'key' => 'KB2', 'state' => 'installed_pending_restart']);
        $this->assertSame([1, ['alpha']], [$j['total'], array_column($j['items'], 'hostname')]);
    }

    public function testWithoutAStateTheListShowsWhatTheRowCountsAndTheOtherStatesAreCountedSeparately(): void
    {
        $this->patch($this->a1, $this->h->clientA, 'KB1', 'available');
        $this->patch($this->a2, $this->h->clientA, 'KB1', 'approved');
        $this->patch($this->b1, $this->h->clientB, 'KB1', 'failed');
        [, $fleet] = $this->get(['patches'], $this->admin);
        $row = array_values(array_filter($fleet['items'], static fn (array $i): bool => $i['update_id'] === 'KB1'))[0];
        $this->assertSame(1, $row['devices'], 'the fleet row counts the computers where the update is available');
        [, $j] = $this->get(['app_devices'], $this->admin, ['kind' => 'update', 'key' => 'KB1']);
        $this->assertSame([1, ['alpha'], 'available'], [$j['total'], array_column($j['items'], 'hostname'), $j['data']['state']], 'the list has the row\'s number without the page doing anything');
        $this->assertSame(['available' => 1, 'declined' => 0, 'scheduled' => 1, 'failed' => 1, 'installed' => 0, 'installed_pending_restart' => 0], $j['data']['state_counts']);
        [, $j] = $this->get(['app_devices'], $this->admin, ['kind' => 'update', 'key' => 'KB1', 'q' => 'bravo']);
        $this->assertSame([0, 1], [$j['total'], $j['data']['state_counts']['scheduled']], 'a search narrows the list, not the counts of the states');
        [, $j] = $this->get(['app_devices'], $this->admin, ['kind' => 'update', 'key' => 'KB1', 'state' => 'all']);
        $this->assertSame([3, 'all'], [$j['total'], $j['data']['state']]);
        [, $j] = $this->get(['app_devices'], $this->scoped, ['kind' => 'update', 'key' => 'KB1', 'state' => 'all']);
        $this->assertSame([1, 1], [$j['total'], $j['data']['state_counts']['failed']], 'the counts are the caller\'s too');
        $this->assertSame(0, $j['data']['state_counts']['available']);
    }

    public function testPagingSearchAndSortingAreTheServers(): void
    {
        foreach ([[$this->a1, $this->h->clientA, '2026-12-03 00:00:00'], [$this->a2, $this->h->clientA, '2026-12-01 00:00:00'], [$this->b1, $this->h->clientB, '2026-12-02 00:00:00']] as [$d, $c, $seen]) {
            $this->patch($d, $c, 'KB3', 'available', ['seen' => $seen]);
        }
        [, $j] = $this->get(['app_devices'], $this->admin, ['kind' => 'update', 'key' => 'KB3', 'limit' => '2', 'offset' => '1']);
        $this->assertSame([3, ['bravo', 'charlie'], 2, 1], [$j['total'], array_column($j['items'], 'hostname'), $j['limit'], $j['offset']]);
        [, $j] = $this->get(['app_devices'], $this->admin, ['kind' => 'update', 'key' => 'KB3', 'sort' => 'last_seen_at', 'dir' => 'desc']);
        $this->assertSame(['alpha', 'charlie', 'bravo'], array_column($j['items'], 'hostname'));
        [, $j] = $this->get(['app_devices'], $this->admin, ['kind' => 'update', 'key' => 'KB3', 'q' => 'ra']);
        $this->assertSame([1, ['bravo']], [$j['total'], array_column($j['items'], 'hostname')]);
        [, $j] = $this->get(['app_devices'], $this->admin, ['kind' => 'update', 'key' => 'KB3', 'q' => '%']);
        $this->assertSame(0, $j['total'], 'a search is text, never a pattern');
        foreach ([['sort' => 'password'], ['dir' => 'sideways'], ['state' => 'nope'], ['limit' => 'x'], ['offset' => '-1']] as $bad) {
            [$c, $j] = $this->get(['app_devices'], $this->admin, ['kind' => 'update', 'key' => 'KB3'] + $bad);
            $this->assertSame([422, 'invalid'], [$c, $j['code']], json_encode($bad));
        }
        [, $j] = $this->get(['app_devices'], $this->admin, ['kind' => 'update', 'key' => 'KB3', 'limit' => '9999']);
        $this->assertSame(100, $j['limit']);
    }

    public function testAPersonLimitedToSomeClientsSeesOnlyTheirComputersAndAnUnknownKeyAndAForeignOneAreTheSame(): void
    {
        $this->patch($this->a1, $this->h->clientA, 'KB4', 'available');
        $this->patch($this->b1, $this->h->clientB, 'KB4', 'available');
        $this->patch($this->a1, $this->h->clientA, 'KBA-only', 'available');
        [$c, $j] = $this->get(['app_devices'], $this->scoped, ['kind' => 'update', 'key' => 'KB4']);   // limited to client B
        $this->assertSame([200, 1, ['charlie']], [$c, $j['total'], array_column($j['items'], 'hostname')]);
        [$foreign, $fj] = $this->get(['app_devices'], $this->scoped, ['kind' => 'update', 'key' => 'KBA-only']);
        [$missing, $mj] = $this->get(['app_devices'], $this->scoped, ['kind' => 'update', 'key' => 'KB-nothing']);
        $this->assertSame([404, $missing], [$foreign, $foreign]);
        $this->assertSame($mj, $fj, 'the same answer for an id only other clients have and one nobody has');
        [$c] = $this->get(['app_devices'], $this->scoped, ['kind' => 'update', 'key' => 'KB4', 'client_id' => (string) $this->h->clientA]);
        $this->assertSame(404, $c);
        [$c] = $this->get(['app_devices'], $this->viewer, ['kind' => 'update', 'key' => 'KB4']);
        $this->assertSame(403, $c, 'the ability of the list it belongs to');
        [$c] = $this->get(['app_devices'], $this->admin, []);
        $this->assertSame(422, $c);
    }

    public function testTheVulnerableApplicationRowListsItsComputersInsideTheCallersScope(): void
    {
        $this->finding($this->a1, 'OpenSSH', '9.2', '9.3');
        $this->finding($this->a1, 'OpenSSH', '9.2', '9.4', 'ADV-2');
        $this->finding($this->a2, 'OpenSSH', '8.0', null);
        $this->finding($this->b1, 'OpenSSH', '9.0', '9.3');
        $this->finding($this->b1, 'Other', '1', '2');
        $this->finding($this->a2, 'Muted', '1', '2', 'ADV-9', 'muted');
        [$c, $j] = $this->get(['app_devices'], $this->admin, ['kind' => 'vulnerability', 'key' => 'OpenSSH']);
        $this->assertSame(200, $c);
        $this->assertSame([3, ['alpha', 'bravo', 'charlie'], ['available', 'no_fix', 'available']], [$j['total'], array_column($j['items'], 'hostname'), array_column($j['items'], 'state')]);
        $this->assertSame(['vulnerability', 'OpenSSH', ['rivet_vuln'], false], [$j['data']['kind'], $j['data']['key'], $j['data']['sources'], $j['data']['can_install']]);
        $this->assertSame(['9.2', '8.0', '9.0'], array_column($j['items'], 'version'));
        $this->assertSame('2026-12-02T03:04:05Z', $j['items'][0]['last_seen_at']);
        [, $j] = $this->get(['app_devices'], $this->admin, ['kind' => 'vulnerability', 'key' => 'OpenSSH', 'state' => 'no_fix']);
        $this->assertSame([1, ['bravo']], [$j['total'], array_column($j['items'], 'hostname')]);
        // a count of the parent list and this one agree
        [, $fleet] = $this->get(['vulnerabilities'], $this->admin);
        $top = array_column($fleet['top_software'], 'devices', 'software_name');
        [, $j] = $this->get(['app_devices'], $this->admin, ['kind' => 'vulnerability', 'key' => 'OpenSSH']);
        $this->assertSame((int) $top['OpenSSH'], $j['total']);

        [$c, $j] = $this->get(['app_devices'], $this->scoped, ['kind' => 'vulnerability', 'key' => 'OpenSSH']);
        $this->assertSame([200, 1, ['charlie']], [$c, $j['total'], array_column($j['items'], 'hostname')]);
        [$fc, $fj] = $this->get(['app_devices'], $this->scoped, ['kind' => 'vulnerability', 'key' => 'Muted']);
        [$mc, $mj] = $this->get(['app_devices'], $this->scoped, ['kind' => 'vulnerability', 'key' => 'Nothing']);
        $this->assertSame([404, 404], [$fc, $mc]);
        $this->assertSame($mj, $fj);
        [$c] = $this->get(['app_devices'], $this->scoped, ['kind' => 'vulnerability', 'key' => 'OpenSSH', 'client_id' => (string) $this->h->clientA]);
        $this->assertSame(404, $c);
        [$c] = $this->get(['app_devices'], $this->viewer, ['kind' => 'vulnerability', 'key' => 'OpenSSH']);
        $this->assertSame(403, $c);
    }

    public function testApproveDeclineAndTheCountsOnlyTakeActiveComputers(): void
    {
        $rev = $this->device('retired-one', $this->h->clientA);
        $revoked = $this->device('revoked-one', $this->h->clientA);
        foreach ([$this->a1, $this->a2, $rev, $revoked] as $d) {
            $this->patch($d, $this->h->clientA, '22222222-0000-4000-8000-00000000a001', 'available');
        }
        $this->h->q("UPDATE endpoint_agent_devices SET retired_at = '2026-12-01 00:00:00' WHERE device_id = $rev");
        $this->h->q("UPDATE endpoint_agent_devices SET revoked_at = '2026-12-01 00:00:00' WHERE device_id = $revoked");
        // the counts of the fleet list and the list of computers agree: two active computers
        [, $fleet] = $this->get(['patches'], $this->admin, ['status' => 'available']);
        $row = array_values(array_filter($fleet['items'], static fn (array $i): bool => $i['update_id'] === '22222222-0000-4000-8000-00000000a001'))[0];
        [, $list] = $this->get(['app_devices'], $this->admin, ['kind' => 'update', 'key' => '22222222-0000-4000-8000-00000000a001']);
        $this->assertSame([2, 2], [$row['devices'], $list['total']]);
        // approve and decline change, and say they changed, only those two
        $r = $this->h->module->patchActions()->approve($this->admin, ['update_ids' => ['22222222-0000-4000-8000-00000000a001']]);
        $this->assertTrue($r->ok, $r->message);
        $this->assertSame(2, $r->data['changed'], 'the number really changed');
        $this->assertSame(2, (int) $this->h->module->sql()->val("SELECT COUNT(*) FROM rmm_patch_available WHERE update_id = '22222222-0000-4000-8000-00000000a001' AND status = 'approved'"));
        $this->assertSame(['available', 'available'], array_column($this->h->module->sql()->all("SELECT status FROM rmm_patch_available WHERE update_id = '22222222-0000-4000-8000-00000000a001' AND device_id IN ($rev, $revoked)"), 'status'), 'a retired or revoked computer is left as it was');
        $r = $this->h->module->patchActions()->decline($this->admin, ['update_ids' => ['22222222-0000-4000-8000-00000000a001']]);
        $this->assertSame(2, $r->data['changed']);
        $this->assertSame(0, (int) $this->h->module->sql()->val("SELECT COUNT(*) FROM rmm_patch_available WHERE update_id = '22222222-0000-4000-8000-00000000a001' AND device_id IN ($rev, $revoked) AND status <> 'available'"));
        // a computer that comes back is simply not approved yet
        $this->h->q("UPDATE endpoint_agent_devices SET retired_at = NULL WHERE device_id = $rev");
        [, $list] = $this->get(['app_devices'], $this->admin, ['kind' => 'update', 'key' => '22222222-0000-4000-8000-00000000a001', 'state' => 'all']);
        $this->assertSame(3, $list['total']);
        $this->assertSame('available', $list['items'][array_search('retired-one', array_column($list['items'], 'hostname'), true)]['state']);
    }

    public function testTheComputersOfAnArchivedClientAreLeftOutToo(): void
    {
        $id = '22222222-0000-4000-8000-00000000a002';
        $this->patch($this->a1, $this->h->clientA, $id, 'available');
        $this->patch($this->b1, $this->h->clientB, $id, 'available');
        $this->h->tenancy->archiveClient($this->h->clientB);
        [, $list] = $this->get(['app_devices'], $this->admin, ['kind' => 'update', 'key' => $id]);
        $this->assertSame([1, ['alpha']], [$list['total'], array_column($list['items'], 'hostname')]);
        [, $fleet] = $this->get(['patches'], $this->admin);
        $this->assertSame(1, array_values(array_filter($fleet['items'], static fn (array $i): bool => $i['update_id'] === $id))[0]['devices']);
        $r = $this->h->module->patchActions()->approve($this->admin, ['update_ids' => [$id]]);
        $this->assertSame(1, $r->data['changed']);
        $this->assertSame('available', $this->h->module->sql()->val("SELECT status FROM rmm_patch_available WHERE update_id = '$id' AND device_id = {$this->b1}"));
    }

    public function testArchivedClientsAreAskedOncePerRequestAndThereIsNoSilentLimit(): void
    {
        $archived = new class implements \RivetCore\Rmm\Contracts\RmmArchivedClientsInterface {
            public int $asked = 0;

            /** @param list<int> $ids */
            public function __construct(public array $ids = [])
            {
            }

            public function archivedClientIds(): array
            {
                ++$this->asked;

                return $this->ids;
            }
        };
        $archived->ids = range(1000, 1999);   // a thousand archived clients, and the one that matters is the last
        $sel = new \RivetCore\Rmm\Read\ActiveSelection($archived);
        for ($i = 0; $i < 50; ++$i) {
            [$cond, $params] = $sel->rows();
        }
        $this->assertSame(1, $archived->asked, 'once for all the calls of the request, not once per pair');
        $this->assertCount(1000, $params, 'every archived client is in the condition, none is cut off');
        $this->assertSame(2, substr_count($cond, 'NOT IN'));
        $archived->ids = range(1, \RivetCore\Rmm\Read\ActiveSelection::MAX_ARCHIVED + 1);
        $this->expectException(\LengthException::class);
        $this->expectExceptionMessage('archived clients');
        (new \RivetCore\Rmm\Read\ActiveSelection($archived))->joined();
    }

    public function testAnArchivedClientBeyondTheFirstFiveHundredIsStillLeftOut(): void
    {
        $id = '22222222-0000-4000-8000-00000000a004';
        $this->patch($this->a1, $this->h->clientA, $id, 'available');
        $this->patch($this->b1, $this->h->clientB, $id, 'available');
        foreach (range(500000, 500799) as $other) {
            $this->h->tenancy->archiveClient($other);
        }
        $this->h->tenancy->archiveClient($this->h->clientB);   // the 801st
        [, $list] = $this->get(['app_devices'], $this->admin, ['kind' => 'update', 'key' => $id]);
        $this->assertSame([1, ['alpha']], [$list['total'], array_column($list['items'], 'hostname')]);
        $r = $this->h->module->patchActions()->approve($this->admin, ['update_ids' => [$id]]);
        $this->assertSame(1, $r->data['changed']);
    }

    public function testTheSummaryOfAnApprovalRequestShowsTheComputersThatCountAtConfirmation(): void
    {
        $id = '22222222-0000-4000-8000-00000000a005';
        foreach ([$this->a1, $this->a2, $this->b1] as $d) {
            $this->patch($d, $d === $this->b1 ? $this->h->clientB : $this->h->clientA, $id, 'available');
        }
        $approvals = $this->h->module->patchApprovals();
        $a = $approvals->requestSecond($approvals->select(['update_ids' => [$id]], null), 10);
        $this->assertSame('Approve 1 update on 3 devices', $a['summary']);
        $request = $this->h->module->approvals()->requestOf($a['approval_id']);
        $c = $approvals->confirmation($request);
        $this->assertSame([3, 0, 'Approve 1 update on 3 devices'], [$c['devices'], $c['dropped'], $c['summary']]);
        // two computers drop out between the request and the confirmation
        $this->h->q("UPDATE endpoint_agent_devices SET retired_at = '2026-12-01 00:00:00' WHERE device_id = {$this->a2}");
        $this->h->tenancy->archiveClient($this->h->clientB);
        $this->h->module->activeSelection()->forget();   // the archived clients are read once per request; this test is one request that changes them
        $c = $approvals->confirmation($request);
        $this->assertSame([1, 2, 3], [$c['devices'], $c['dropped'], $c['requested_devices']]);
        $this->assertStringContainsString('Approve 1 update on 1 device', $c['summary']);
        $this->assertStringContainsString('the request named 1 on 3', $c['summary']);
        $this->assertStringContainsString('2 no longer apply', $c['summary']);
        // what the approver reads over REST is the same, with the old text beside it
        [$code, $j] = $this->get(['approvals', (string) $a['approval_id']], $this->admin);
        $this->assertSame(200, $code);
        $this->assertSame([1, 2, 'Approve 1 update on 3 devices', 3], [$j['approval']['device_count'], $j['approval']['dropped'], $j['approval']['requested_summary'], $j['approval']['requested_device_count']]);
        $this->assertStringContainsString('2 no longer apply', $j['approval']['summary']);
        // and confirming approves only what still counts, and says so
        $r = $approvals->applyApproved($request, $a['approval_id'], 1);
        $this->assertSame([1, 3, 2], [$r['approved'], $r['requested'], $r['dropped']]);
    }

    public function testAnUpdateInstalledInBetweenIsCountedAsDroppedAtConfirmationAndAtApplying(): void
    {
        $id = '22222222-0000-4000-8000-00000000a006';
        foreach ([$this->a1, $this->a2, $this->b1] as $d) {
            $this->patch($d, $d === $this->b1 ? $this->h->clientB : $this->h->clientA, $id, 'available');
        }
        $approvals = $this->h->module->patchApprovals();
        $a = $approvals->requestSecond($approvals->select(['update_ids' => [$id]], null), 10);
        $request = $this->h->module->approvals()->requestOf($a['approval_id']);
        $this->h->q("UPDATE rmm_patch_available SET status = 'installed' WHERE device_id = {$this->a2} AND update_id = '$id'");
        $c = $approvals->confirmation($request);
        $this->assertSame([2, 1], [$c['devices'], $c['dropped']]);
        $r = $approvals->applyApproved($request, $a['approval_id'], 1);
        $this->assertSame([2, 3, 1], [$r['approved'], $r['requested'], $r['dropped']], 'the same numbers as the confirmation showed');
        $this->assertSame('installed', $this->h->module->sql()->val("SELECT status FROM rmm_patch_available WHERE device_id = {$this->a2} AND update_id = '$id'"));
    }

    public function testTheKindsAreChosenByTheCallerAndAnUnknownOrUnavailableOneIs422(): void
    {
        foreach ([['kind' => 'nope', 'key' => 'x'], ['key' => 'x'], ['kind' => 'update', 'key' => ''], ['kind' => 'update'], ['kind' => 'update', 'key' => 'x', 'client_id' => 'abc']] as $q) {
            [$c, $j] = $this->get(['app_devices'], $this->admin, $q);
            $this->assertSame([422, 'invalid'], [$c, $j['code']], json_encode($q));
        }
        [$c, $j] = $this->get(['app_devices'], $this->admin, ['kind' => 'nope', 'key' => 'x']);
        $this->assertStringContainsString('update, vulnerability, wazuh', $j['error']);
        $h = new RmmHarness(null, null, ['allow_linux' => true], false, null, new AllowUsersPolicy([1 => true]));
        $h->enable();
        [$c, $j] = $h->tech('GET', ['app_devices'], new RmmPrincipal(1, 'A'), null, ['kind' => 'wazuh', 'key' => 'curl']);
        $this->assertSame([422, 'invalid'], [$c, $j['code']], 'wazuh is a 422 until the security module hands its source over');
        [$c] = $this->h->tech('POST', ['app_devices'], $this->admin, []);
        $this->assertSame(405, $c);
    }

    public function testTheWazuhKindGoesToTheSourceWithTheCallersVisibleClientsAndKeepsTheShape(): void
    {
        $this->securityOn();
        [$c, $j] = $this->get(['app_devices'], $this->scoped, ['kind' => 'wazuh', 'key' => 'curl', 'limit' => '5']);
        $this->assertSame([200, 1], [$c, $j['total']]);
        $this->assertSame(['wazuh', 'curl', ['wazuh'], false, 'x'], [$j['data']['kind'], $j['data']['key'], $j['data']['sources'], $j['data']['can_install'], $j['data']['read_at']]);
        $this->assertSame([['user' => 16, 'visible' => [$this->h->clientB], 'key' => 'curl', 'client' => null, 'limit' => 5]], $this->wazuh->calls);
        [$c, $j] = $this->get(['app_devices'], $this->scoped, ['kind' => 'wazuh', 'key' => 'unknown']);
        [$c2, $j2] = $this->get(['app_devices'], $this->scoped, ['kind' => 'wazuh', 'key' => 'curl', 'client_id' => (string) $this->h->clientA]);
        $this->assertSame([404, 404], [$c, $c2]);
        $this->assertSame($j, $j2, 'a client the caller may not see answers like an unknown app');
        $before = count($this->wazuh->calls);
        [$c] = $this->get(['app_devices'], $this->viewer, ['kind' => 'wazuh', 'key' => 'curl']);
        $this->assertSame(404, $c, 'a person without the Security right gets the answer of an unknown app, and the source is not asked');
        $this->assertCount($before, $this->wazuh->calls);
        [$c] = $this->get(['app_devices'], new RmmPrincipal(99, 'nobody'), ['kind' => 'wazuh', 'key' => 'curl']);
        $this->assertSame(403, $c);
        [$c] = $this->get(['app_devices'], $this->admin, ['kind' => 'wazuh', 'key' => 'curl']);
        $this->assertSame(200, $c, 'a caller who sees every client is not limited to the clients that have rows in the Security tables');
        $this->assertSame([$this->h->clientA, $this->h->clientB], $this->wazuh->calls[count($this->wazuh->calls) - 1]['visible'], 'the source is asked for every client that has computers');
        [$c, $j] = $this->get(['app_devices'], $this->admin, ['kind' => 'wazuh', 'key' => 'curl', 'state' => 'nope']);
        $this->assertSame(422, $c, 'the states are the source\'s');
    }

    public function testWithoutAnAccessPolicyTheWazuhKindAsksTheSourceForNobody(): void
    {
        $this->securityOn();
        $m = $this->h->module;
        $actions = new \RivetCore\Rmm\Technician\AppDevicesActions($m->patchActions(), $m->vulnerabilityActions(), $m->authorizer(), ['wazuh' => $this->wazuh], $m->sql(), null, $m->settings());
        $before = count($this->wazuh->calls);
        foreach ([[], ['client_id' => (string) $this->h->clientB]] as $extra) {
            foreach ([$this->admin, $this->scoped] as $who) {
                $r = $actions->devices($who, ['kind' => 'wazuh', 'key' => 'curl'] + $extra);
                $this->assertSame(404, $r->http, 'fail closed: nobody is known to hold the Security right, so the answer is that of an unknown app');
            }
        }
        $this->assertCount($before, $this->wazuh->calls, 'the source is never asked');
    }

    public function testTheWazuhSwitchIsCheckedByCoreBeforeTheSourceIsAsked(): void
    {
        $before = count($this->wazuh->calls);
        [$c, $j] = $this->get(['app_devices'], $this->scoped, ['kind' => 'wazuh', 'key' => 'curl']);
        $this->assertSame([422, 'invalid'], [$c, $j['code']], 'with the switch off the kind is not available, like a missing source');
        $this->assertCount($before, $this->wazuh->calls);
        $this->securityOn();
        [$c] = $this->get(['app_devices'], $this->scoped, ['kind' => 'wazuh', 'key' => 'curl']);
        $this->assertSame(200, $c);
    }

    public function testComputersThatCannotTakeTheUpdateNowAreListedAndMarked(): void
    {
        $id = '22222222-0000-4000-8000-00000000a003';
        foreach ([$this->a1, $this->a2, $this->b1] as $d) {
            $this->patch($d, $d === $this->b1 ? $this->h->clientB : $this->h->clientA, $id, 'available');
        }
        $this->h->q("UPDATE endpoint_agent_devices SET last_checkin_at = '" . gmdate('Y-m-d H:i:s', time() - 86400 * 30) . "' WHERE device_id = {$this->a1}");
        $this->h->q("UPDATE endpoint_agent_devices SET last_checkin_at = '" . gmdate('Y-m-d H:i:s') . "', pending_reboot = 1 WHERE device_id = {$this->a2}");
        $this->h->q("UPDATE endpoint_agent_devices SET last_checkin_at = '" . gmdate('Y-m-d H:i:s') . "' WHERE device_id = {$this->b1}");
        [, $j] = $this->get(['app_devices'], $this->admin, ['kind' => 'update', 'key' => $id]);
        $this->assertSame(3, $j['total'], 'nothing is left out: the number is the row\'s');
        $this->assertSame(['offline', 'restart_pending', null], array_column($j['items'], 'blocked_by'));
    }

    public function testWithFiveThousandDevicesTheLookupIsFastAndReadsOnlyTheRowsOfTheKey(): void
    {
        $db = $this->h->module->sql();
        $now = '2026-12-01 00:00:00';
        // independent of what other tests (or an earlier run) left in the database: every key and install id of this test carries a run-specific tag, and its rows are removed at the end
        $run = bin2hex(random_bytes(3));
        $install = '00000000-0000-4000-9000-' . $run;
        $this->installTag = $install;
        $big = "KB-BIG-$run";
        $bigApp = "BigApp-$run";
        $rare = "KB-RARE-$run";
        $rareApp = "RareApp-$run";
        $this->h->q('SET autocommit = 0');
        for ($i = 0; $i < 5000; $i += 500) {
            $v = [];
            for ($j = $i; $j < $i + 500; ++$j) {
                $v[] = sprintf("('%s%06d', 'host-%05d', 'linux', %d, 'linked', '%s')", $install, $j, $j, $j % 2 === 0 ? $this->h->clientA : $this->h->clientB, $now);
            }
            $this->h->q('INSERT INTO endpoint_agent_devices (install_id, hostname, os, client_id, link_state, first_seen_at) VALUES ' . implode(',', $v));
        }
        $this->h->q('COMMIT');
        $this->h->q('SET autocommit = 1');
        $ids = array_map('intval', array_column($db->all("SELECT device_id FROM endpoint_agent_devices WHERE install_id LIKE '$install%' ORDER BY device_id"), 'device_id'));
        $this->assertCount(5000, $ids);
        foreach (array_chunk($ids, 500) as $chunk) {
            $p = [];
            $f = [];
            foreach ($chunk as $d) {
                $client = $d % 2 === 0 ? $this->h->clientA : $this->h->clientB;
                $p[] = "($d, $client, '$big', 'T', 'security', 'available', '$now', '$now')";
                $f[] = "($d, 'k$d', 'ADV-BIG', '$bigApp', '1.0', '1.1', 'high', 'open', '$now', '$now')";
                for ($o = 1; $o <= 7; ++$o) {   // a real fleet has many other updates and applications on every device
                    $p[] = "($d, $client, 'KB-OTHER-$o', 'T', 'security', 'available', '$now', '$now')";
                    $f[] = "($d, 'k$d-$o', 'ADV-$o', 'Other$o', '1.0', '1.1', 'high', 'open', '$now', '$now')";
                }
            }
            $this->h->q('INSERT INTO rmm_patch_available (device_id, client_id, update_id, title, kind, status, first_seen_at, last_seen_at) VALUES ' . implode(',', $p));
            $this->h->q('INSERT INTO rmm_vuln_finding (device_id, software_key, advisory_id, software_name, installed_version, fixed_version, severity, status, first_seen_at, last_seen_at) VALUES ' . implode(',', $f));
        }
        // an update and an application that only ten of the 5000 computers have: a lookup that started from the device table would read all of them
        $rareP = [];
        $rareF = [];
        foreach (array_slice($ids, 0, 10) as $d) {
            $client = $d % 2 === 0 ? $this->h->clientA : $this->h->clientB;
            $rareP[] = "($d, $client, '$rare', 'T', 'security', 'available', '$now', '$now')";
            $rareF[] = "($d, 'kr$d', 'ADV-RARE', '$rareApp', '1.0', '1.1', 'high', 'open', '$now', '$now')";
        }
        $this->h->q('INSERT INTO rmm_patch_available (device_id, client_id, update_id, title, kind, status, first_seen_at, last_seen_at) VALUES ' . implode(',', $rareP));
        $this->h->q('INSERT INTO rmm_vuln_finding (device_id, software_key, advisory_id, software_name, installed_version, fixed_version, severity, status, first_seen_at, last_seen_at) VALUES ' . implode(',', $rareF));
        $this->h->q('ANALYZE TABLE rmm_patch_available, rmm_vuln_finding, endpoint_agent_devices');

        foreach ([['app_devices', null, ['kind' => 'update', 'key' => $big]], ['app_devices', null, ['kind' => 'vulnerability', 'key' => $bigApp]]] as [$a, $b, $q]) {
            $t = microtime(true);
            [$c, $j] = $this->get([$a], $this->admin, $q + ['limit' => '50', 'sort' => 'last_seen_at', 'dir' => 'desc']);
            $took = microtime(true) - $t;
            $this->assertSame([200, 5000, 50], [$c, $j['total'], count($j['items'])]);
            $this->assertLessThan(2.0, $took, "{$q['kind']} took $took s");
            fwrite(STDERR, sprintf("\n[5000 devices] %s: %.3f s\n", $q['kind'], $took));
            [$c, $j] = $this->get([$a], $this->scoped, $q);
            $this->assertSame([200, 2500], [$c, $j['total']], 'the scoped total counts only their computers');
        }
        // the rows the database READS for a rare key, counted by the engine itself on the connection that ran the real request (not the name of an index, which an optimizer may
        // replace): the lookup starts from the key's rows, so it reads about ten rows and never the 5000 devices, whatever the version of the engine
        $reads = static function (\RivetCore\Rmm\Support\Sql $sql): int {
            $n = 0;
            foreach ($sql->all("SHOW SESSION STATUS WHERE Variable_name IN ('Handler_read_first', 'Handler_read_next', 'Handler_read_prev', 'Handler_read_rnd', 'Handler_read_rnd_next', 'Handler_read_last')") as $r) {
                $n += (int) $r['Value'];
            }

            return $n;
        };
        foreach ([['update', $rare], ['vulnerability', $rareApp]] as [$kind, $key]) {
            $this->get(['app_devices'], $this->admin, ['kind' => $kind, 'key' => $key]);   // the first call warms what is cached (settings, schema)
            $r0 = $reads($db);
            $t = microtime(true);
            [$c, $j] = $this->get(['app_devices'], $this->admin, ['kind' => $kind, 'key' => $key] + ($kind === 'update' ? ['state' => 'all'] : []));
            $took = microtime(true) - $t;
            $read = $reads($db) - $r0;
            $this->assertSame([200, 10], [$c, $j['total']]);
            fwrite(STDERR, sprintf("[rare %s] %d rows read in %.3f s\n", $kind, $read, $took));
            $this->assertLessThan(600, $read, "$kind: a key that ten computers have read $read rows; 5000 would mean it started from the device table");
        }
    }
}
