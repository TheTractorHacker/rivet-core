<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Tests\Support\AutomationTestCase;

/** Batched reads: check history for many keys, tag/group listings, the policy list with assignments, the policy detail without versions, the device policy layers. */
final class PerfBatchingTest extends AutomationTestCase
{
    private int $a = 0;
    private int $b = 0;

    protected function setUp(): void
    {
        parent::setUp();
        [$this->a] = $this->device('A-1', null, 'linux');
        [$this->b] = $this->device('B-1', $this->h->clientB, 'linux');
    }

    private function statements(callable $f): int
    {
        $before = $this->h->counting->statements;
        $f();

        return $this->h->counting->statements - $before;
    }

    // ------------------------------------------------------------------ 1. checkHistoryMany

    private function seedHistory(int $device, int $keys, int $rows): void
    {
        $store = new \RivetCore\Rmm\Store\MariaDb\MariaDbCheckHistoryStore(new \RivetCore\Rmm\Support\Sql($this->h->db, $this->h->clock));
        $now = $this->h->clock->now()->getTimestamp();
        for ($k = 0; $k < $keys; ++$k) {
            $e = [];
            for ($i = 0; $i < $rows; ++$i) {
                $e[] = ['key' => "chk$k", 'status' => $i % 3 === 0 ? 'fail' : 'ok', 'detail' => "d$i", 'at' => gmdate('Y-m-d H:i:s', $now - 3600 * 5 + $i * 60)];
            }
            $e[] = ['key' => "chk$k", 'status' => 'warn', 'detail' => 'old', 'at' => gmdate('Y-m-d H:i:s', $now - 3600 * 50)];
            $store->append($device, $e);
        }
    }

    public function testCheckHistoryManyEqualsOneByOneInTwoStatements(): void
    {
        $this->seedHistory($this->a, 6, 8);
        $r = $this->h->module->readModel();
        $keys = ['chk0', 'chk1', 'chk2', 'chk3', 'chk4', 'chk5', 'nope'];
        $many = [];
        $n = $this->statements(function () use ($r, $keys, &$many): void {
            $many = $r->checkHistoryMany($this->a, $keys, 24, 5);
        });
        $this->assertSame(2, $n, 'one statement for the results, one for the state before the window');
        $this->assertSame($keys, array_keys($many));
        foreach ($keys as $k) {
            $one = $r->checkHistory($this->a, $k, 24, 5);
            $this->assertSame([$one['key'], $one['points'], $one['changes'], $one['hours']], [$many[$k]['key'], $many[$k]['points'], $many[$k]['changes'], $many[$k]['hours']], $k);   // (the second-resolution figures drift with the wall clock)
            $this->assertEqualsWithDelta($one['availability_pct'] ?? 0.0, $many[$k]['availability_pct'] ?? 0.0, 0.5, $k);
        }
        $this->assertCount(5, $many['chk0']['points'], 'the per-key limit holds');
        $this->assertSame([], $many['nope']['points']);
        $this->assertSame([], $r->checkHistoryMany($this->a, []));
    }

    public function testCheckHistoryManyCapsTheKeyCountAndSkipsJunk(): void
    {
        $this->seedHistory($this->a, 1, 2);
        $keys = array_map(static fn (int $i): string => "k$i", range(0, 150));
        $out = $this->h->module->readModel()->checkHistoryMany($this->a, ['chk0', 'chk0', ...$keys], 1, 10);
        $this->assertCount(100, $out);
        $this->assertArrayHasKey('chk0', $out);
    }

    public function testCheckHistoryManyNeverCrossesDevices(): void
    {
        $this->seedHistory($this->a, 2, 4);
        $out = $this->h->module->readModel()->checkHistoryMany($this->b, ['chk0', 'chk1'], 24, 50);
        $this->assertSame([], $out['chk0']['points'], 'device B has no rows of device A');
        $this->assertNull($out['chk0']['availability_pct']);
    }

    // ------------------------------------------------------------------ 2. tags and groups

    public function testGroupsUseAFixedNumberOfStatementsAndCountLikeBefore(): void
    {
        $svc = $this->h->module->groups();
        $t1 = $this->tagDevice($this->a, 'web');
        $this->tagDevice($this->b, 'web');
        $gs = [];
        for ($i = 0; $i < 12; ++$i) {
            $gs[] = (int) $svc->create("G$i")['group_id'];
        }
        $svc->addDevices($gs[0], [$this->a, $this->b]);
        $svc->addDevices($gs[1], [$this->a]);
        $this->h->module->groups()->setTags($gs[1], [$t1]);   // a is a member by hand AND by tag: counted once
        $this->h->module->groups()->setTags($gs[2], [$t1]);
        $r = $this->h->module->readModel();
        $rows = [];
        $n = $this->statements(function () use ($r, &$rows): void {
            $rows = $r->groups();
        });
        $this->assertSame(3, $n, 'groups, tags, one grouped count');
        $by = array_column($rows, null, 'group_id');
        $this->assertSame([2, 2, 2, 0], [$by[$gs[0]]['device_count'], $by[$gs[1]]['device_count'], $by[$gs[2]]['device_count'], $by[$gs[3]]['device_count']]);
        $this->assertSame([['tag_id' => $t1, 'name' => 'web']], $by[$gs[2]]['tags']);
        // the same numbers the per-group count gives
        foreach ($gs as $g) {
            $this->assertSame($svc->memberCount($g), $by[$g]['device_count']);
        }
        $this->assertSame(2, $this->statements(static function () use ($r): void {
            $r->groups(null, false);
        }));
        $this->assertNull($r->groups(null, false)[0]['device_count']);
    }

    public function testTagsWithoutCountsIsOneStatementAndKeepsTheRows(): void
    {
        $this->tagDevice($this->a, 'alpha');
        $r = $this->h->module->readModel();
        $with = $r->tags();
        $without = $r->tags(null, false);
        $this->assertSame(1, $with[0]['device_count']);
        $this->assertNull($without[0]['device_count']);
        unset($with[0]['device_count'], $without[0]['device_count']);
        $this->assertSame($with, $without);
    }

    public function testLimitedUserCountsOnlyTheirClientsInGroupsAndTags(): void
    {
        $this->tagDevice($this->a, 'shared');
        $this->tagDevice($this->b, 'shared');
        $g = (int) $this->h->module->groups()->create('Mixed')['group_id'];
        $this->h->module->groups()->addDevices($g, [$this->a, $this->b]);
        $visible = [$this->h->clientB];
        $grp = $this->h->module->readModel()->groups($visible);
        $this->assertSame(1, $grp[0]['device_count'], 'only Dept B counts');
        $this->assertSame(1, $this->h->module->readModel()->tags($visible)[0]['device_count']);
        // over the API with the restricted technician
        [, $j] = $this->h->tech('GET', ['groups'], $this->scoped);
        $this->assertSame(1, $j['data'][0]['device_count']);
        [, $j] = $this->h->tech('GET', ['groups'], $this->tech);
        $this->assertSame(2, $j['data'][0]['device_count']);
        $this->assertSame(0, $this->h->module->readModel()->groups([])[0]['device_count'], 'no visible client sees no device (the unassigned bucket aside)');
    }

    // ------------------------------------------------------------------ 3, 4. policy list and detail

    private function manyPolicies(int $n): array
    {
        $ids = [];
        for ($i = 0; $i < $n; ++$i) {
            $p = $this->policy("P$i", ['check.c1' => ['type' => 'disk', 'params' => ['mount' => '/'], 'interval_s' => 300]]);
            $ids[] = (int) $p['policy_id'];
        }

        return $ids;
    }

    public function testPolicyListEmbedsAssignmentsInOneExtraStatementAndDefaultIsUnchanged(): void
    {
        $ids = $this->manyPolicies(5);
        $store = $this->h->module->policyStore();
        $store->assign($ids[0], ['scope_type' => 'global'], 1);
        $store->assign($ids[0], ['scope_type' => 'client', 'scope_id' => $this->h->clientA], 1);
        $store->assign($ids[1], ['scope_type' => 'client', 'scope_id' => $this->h->clientB], 1);

        [, $plain] = $this->h->tech('GET', ['policies'], $this->tech);
        $this->assertArrayNotHasKey('assignment_list', $plain['data'][0]);
        $this->assertSame(2, $plain['data'][0]['assignments'], 'the count stays a count');

        $n = $this->statements(function () use (&$j): void {
            [, $j] = $this->h->tech('GET', ['policies'], $this->tech, null, ['assignments' => '1']);
        });
        $by = array_column($j['data'], null, 'policy_id');
        $this->assertCount(2, $by[$ids[0]]['assignment_list']);
        $this->assertSame([], $by[$ids[4]]['assignment_list']);
        [, $one] = $this->h->tech('GET', ['policies', (string) $ids[0]], $this->tech);
        $this->assertSame($one['assignments'], $by[$ids[0]]['assignment_list'], 'the same rows GET policies/{id} gives');
        $this->assertLessThanOrEqual(4, $n, 'a few reads (authz, policies, assignments), not one per policy');
    }

    public function testPolicyListAssignmentsHideOtherClientsFromALimitedUser(): void
    {
        $ids = $this->manyPolicies(2);
        $store = $this->h->module->policyStore();
        $store->assign($ids[0], ['scope_type' => 'client', 'scope_id' => $this->h->clientA], 1);
        $store->assign($ids[0], ['scope_type' => 'client', 'scope_id' => $this->h->clientB], 1);
        $store->assign($ids[1], ['scope_type' => 'device', 'scope_id' => $this->a], 1);
        $store->assign($ids[1], ['scope_type' => 'device', 'scope_id' => $this->b], 1);
        [, $j] = $this->h->tech('GET', ['policies'], $this->scoped, null, ['assignments' => '1']);
        $by = array_column($j['data'], null, 'policy_id');
        $this->assertSame([$this->h->clientB], array_column($by[$ids[0]]['assignment_list'], 'scope_id'));
        $this->assertSame([$this->b], array_column($by[$ids[1]]['assignment_list'], 'scope_id'));
        [, $all] = $this->h->tech('GET', ['policies'], $this->tech, null, ['assignments' => '1']);
        $this->assertCount(2, array_column($all['data'], null, 'policy_id')[$ids[0]]['assignment_list']);
    }

    public function testPolicyDetailWithoutVersions(): void
    {
        $id = $this->manyPolicies(1)[0];
        [, $with] = $this->h->tech('GET', ['policies', (string) $id], $this->tech);
        $this->assertNotSame([], $with['versions']);
        $n = $this->statements(function () use ($id, &$j): void {
            [, $j] = $this->h->tech('GET', ['policies', (string) $id], $this->tech, null, ['versions' => '0']);
        });
        $this->assertSame([], $j['versions']);
        $this->assertSame($with['policy'], $j['policy']);
        $this->assertSame($with['assignments'], $j['assignments']);
        $m = $this->statements(function () use ($id): void {
            $this->h->tech('GET', ['policies', (string) $id], $this->tech);
        });
        $this->assertSame($m - 1, $n, 'the versions statement is skipped');
    }

    public function testPolicyDetailWithoutVersionsStillHidesOtherClientsAssignments(): void
    {
        $id = $this->manyPolicies(1)[0];
        $store = $this->h->module->policyStore();
        $store->assign($id, ['scope_type' => 'client', 'scope_id' => $this->h->clientA], 1);
        $store->assign($id, ['scope_type' => 'client', 'scope_id' => $this->h->clientB], 1);
        [, $j] = $this->h->tech('GET', ['policies', (string) $id], $this->scoped, null, ['versions' => '0']);
        $this->assertSame([$this->h->clientB], array_column($j['assignments'], 'scope_id'));
    }

    // ------------------------------------------------------------------ 5. device policy layers

    public function testDevicePolicyLayersCarrySettingsAndOverridesInTwoStatements(): void
    {
        $ids = $this->manyPolicies(4);
        $store = $this->h->module->policyStore();
        $store->assign($ids[0], ['scope_type' => 'global'], 1);
        $store->assign($ids[1], ['scope_type' => 'client', 'scope_id' => $this->h->clientA, 'overrides' => ['check.c1' => ['type' => 'disk', 'params' => ['mount' => '/data'], 'interval_s' => 600]]], 1);
        $store->assign($ids[2], ['scope_type' => 'device', 'scope_id' => $this->a], 1);
        $n = $this->statements(function () use (&$j): void {
            [, $j] = $this->h->tech('GET', [(string) $this->a, 'policy'], $this->tech);
        });
        $layers = $j['layers'];
        $this->assertCount(3, $layers);
        $this->assertSame('P0', $layers[0]['policy']);
        foreach ($layers as $l) {
            $this->assertArrayHasKey('settings', $l);
            $this->assertArrayHasKey('overrides', $l);
            $this->assertSame(['assignment_id', 'policy_id', 'policy', 'scope_type', 'priority', 'enforce', 'settings', 'overrides'], array_keys($l), 'the old keys first, the new ones added');
        }
        $this->assertEquals((object) [], (object) $layers[0]['overrides']);
        $this->assertSame(600, $layers[1]['overrides']['check.c1']['value']['interval_s']);
        $this->assertSame('/data', $layers[1]['settings']['check.c1']['value']['params']['mount'], 'settings are the policy with the overrides laid over');
        $this->assertLessThanOrEqual(6, $n, 'authz, device, layers, state, settings: none per policy');
        $perPolicy = $this->statements(function () use ($ids, $store): void {
            $store->assign($ids[3], ['scope_type' => 'global'], 1);
            $this->h->tech('GET', [(string) $this->a, 'policy'], $this->tech);
        });
        $this->assertGreaterThan(0, $perPolicy);
        $m = $this->statements(function (): void {
            $this->h->tech('GET', [(string) $this->a, 'policy'], $this->tech);
        });
        $this->assertSame($n, $m, 'a fourth layer costs no extra statement');
    }

    public function testDevicePolicyOfAnotherClientIsStill404AndScriptTextStaysHiddenInLayers(): void
    {
        $p = $this->policy('Scripty', ['check.s' => ['type' => 'script', 'params' => ['script' => 'echo SECRETBODY', 'language' => 'bash'], 'interval_s' => 600]]);
        $this->h->module->policyStore()->assign((int) $p['policy_id'], ['scope_type' => 'global'], 1);
        [$c] = $this->h->tech('GET', [(string) $this->a, 'policy'], $this->scoped);
        $this->assertSame(404, $c, 'Dept A is not visible to the restricted technician');
        [$c, $j] = $this->h->tech('GET', [(string) $this->b, 'policy'], $this->scoped);
        $this->assertSame(200, $c);
        $this->assertStringContainsString('SECRETBODY', (string) json_encode($this->h->tech('GET', [(string) $this->b, 'policy'], $this->tech)[1]['layers']));
        $this->h->policy->grant(16, [\RivetCore\Rmm\Authz\RmmAbility::DEVICE_VIEW]);
        $this->h->module->authorizer()->forget();
        [, $j] = $this->h->tech('GET', [(string) $this->b, 'policy'], $this->scoped);
        $this->assertStringNotContainsString('SECRETBODY', (string) json_encode($j));
    }
}
