<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use RivetCore\Security\Wazuh\WazuhException;
use RivetCore\Security\Wazuh\WazuhRequest;
use RivetCore\Security\Wazuh\WazuhResponse;
use RivetCore\Security\Wazuh\WazuhTransport;
use RivetCore\Testing\FakeWazuhServer;

/**
 * `GET wazuh/agent_overview`: the agents, their groups and the groups' counts of many clients in one answer from the list the last sync stored. The manager is
 * asked at most once per connection (not at all after a sync), the same visibility holds per client as in the per-client reads, and a manager that does not answer
 * leaves the stored list with its age.
 */
final class WazuhAgentOverviewTest extends WazuhHardeningTestCase
{
    private function listCalls(FakeWazuhServer $w): int
    {
        return count(array_filter($w->log, static fn (string $l): bool => preg_match('#^GET /agents(\?.*)?$#', $l) === 1));
    }

    /** @return array<string,mixed> */
    private function overview(int $user, array $query = []): array
    {
        [$s, $j] = $this->call($user, 'GET', ['wazuh', 'agent_overview'], $query);
        $this->assertSame(200, $s, (string) json_encode($j));

        return $j;
    }

    private function seed(): array
    {
        $this->boot(['wazuh_auto_match_by_name' => true]);
        $this->wazuh->addAgent('001', 'a1', '10.0.0.11', groups: ['grp-a', 'web'])->addAgent('002', 'a2', '10.0.0.12', groups: ['grp-a'])
            ->addAgent('003', 'b1', '10.0.1.11', groups: ['grp-b', 'web'])->addAgent('004', 'stray', '10.0.9.9', groups: ['lost']);
        $d = ['a1' => $this->device($this->a, 'a1', '10.0.0.11'), 'a2' => $this->device($this->a, 'a2', '10.0.0.12'), 'b1' => $this->device($this->b, 'b1', '10.0.1.11')];
        $this->createGlobal();
        $this->syncAll();

        return $d;
    }

    public function testTwentyClientsAreAnsweredFromTheStoredListWithoutAskingTheManager(): void
    {
        $d = $this->seed();
        $this->wazuh->log = [];
        $ids = array_merge([$this->a, $this->b], range(900, 917));   // 20 clients of one company-wide connection
        $j = $this->overview(self::SUPER, ['client_ids' => implode(',', $ids)]);
        $this->assertSame(0, $this->listCalls($this->wazuh), 'no manager call at all');
        $this->assertSame([], $this->wazuh->log);
        $this->assertCount(1, $j['connections']);
        $this->assertSame('stored', $j['connections'][0]['source']);
        $this->assertIsInt($j['connections'][0]['age_seconds']);
        $byName = [];
        foreach ($j['items'] as $i) {
            $byName[$i['name']] = $i;
        }
        $this->assertSame(['a1', 'a2', 'b1'], array_keys($byName));
        $this->assertSame($this->a, $byName['a1']['client_id']);
        $this->assertSame($d['b1'], $byName['b1']['device_id']);
        $this->assertSame(['grp-a', 'web'], $byName['a1']['groups'], 'each agent carries its current groups');
        $this->assertSame([['name' => 'grp-a', 'agent_count' => 2], ['name' => 'grp-b', 'agent_count' => 1], ['name' => 'web', 'agent_count' => 2]], $j['groups']);
        // the administrator also sees what nobody owns, with name and address, and the fleet's groups
        $this->assertSame(['stray'], array_column($j['unlinked'], 'name'));
        $this->assertSame('10.0.9.9', $j['unlinked'][0]['ip']);
        $this->assertContains('lost', array_column($j['all_groups'], 'name'));
    }

    public function testALimitedPersonSeesOnlyTheirClientsAlsoInCountsAndErrors(): void
    {
        $this->seed();
        foreach ([self::SCOPED, self::VIEWER] as $user) {
            $this->wazuh->log = [];
            $j = $this->overview($user, $user === self::SCOPED ? [] : ['client_ids' => (string) $this->a]);
            $this->assertSame(0, $this->listCalls($this->wazuh));
            $text = (string) json_encode($j);
            $this->assertSame(['a1', 'a2'], array_column($j['items'], 'name'), "user $user");
            $this->assertDoesNotMatchRegularExpression('/\bb1\b|grp-b|stray|10\.0\.9\.9|10\.0\.1\.11|\blost\b/', $text);
            $this->assertArrayNotHasKey('unlinked', $j);
            $this->assertArrayNotHasKey('all_groups', $j);
            $this->assertSame([['name' => 'grp-a', 'agent_count' => 2], ['name' => 'web', 'agent_count' => 1]], $j['groups']);
            $this->assertSame([$this->a], $j['connections'][0]['client_ids']);
        }
        // asking for a client the person may not see gives the same as asking for none
        $j = $this->overview(self::SCOPED, ['client_ids' => (string) $this->b]);
        $this->assertSame([], $j['items']);
        $this->assertSame([], $j['connections']);
        // a person whose role cannot read it at all
        $this->assertSame([], $this->overview(self::VIEWER, ['client_ids' => '999999'])['items']);
    }

    public function testAHiddenOrWaitingLinkShowsNothing(): void
    {
        $d = $this->seed();
        $this->h->db->execute('UPDATE security_wazuh_link SET suspended_at = ? WHERE device_id = ?', [gmdate('Y-m-d H:i:s'), $d['a1']]);
        $j = $this->overview(self::SUPER, ['client_ids' => (string) $this->a]);
        $this->assertSame(['a2'], array_column($j['items'], 'name'), 'a hidden link is not shown');
        // the manager lists another computer under the agent id of a2 now: it waits, nothing of it is shown
        $this->h->db->execute('UPDATE security_wazuh_link SET agent_registered = ? WHERE device_id = ?', ['2025-05-05T00:00:00Z', $d['a2']]);
        $j = $this->overview(self::SUPER, ['client_ids' => (string) $this->a]);
        $this->assertSame([], $j['items']);
        $this->assertSame(1, $j['connections'][0]['waiting']);
    }

    public function testRefreshAsksTheManagerOnceAndNotWhenTheStoredListIsYoung(): void
    {
        $this->seed();
        $this->h->db->execute('UPDATE security_wazuh_agent_snapshot SET read_at = ?', [gmdate('Y-m-d H:i:s', time() - 3600)]);
        $this->wazuh->addAgent('005', 'late', '10.0.0.50');
        $this->wazuh->log = [];
        $j = $this->overview(self::SUPER, ['refresh' => '1']);
        $this->assertSame(1, $this->listCalls($this->wazuh));
        $this->assertSame('live', $j['connections'][0]['source']);
        $this->assertContains('late', array_column($j['unlinked'], 'name'));
        // asking again right away is answered from what was just stored
        $this->wazuh->log = [];
        $j = $this->overview(self::SUPER, ['refresh' => '1']);
        $this->assertSame(0, $this->listCalls($this->wazuh));
        $this->assertSame('stored', $j['connections'][0]['source']);
    }

    public function testAManagerThatDoesNotAnswerLeavesTheStoredListWithItsAge(): void
    {
        $this->seed();
        $this->h->db->execute('UPDATE security_wazuh_agent_snapshot SET read_at = ?', [gmdate('Y-m-d H:i:s', time() - 3600)]);
        $this->wazuh->failWith = 'unreachable';
        $j = $this->overview(self::SUPER, ['refresh' => '1']);
        $this->assertSame(['a1', 'a2', 'b1'], array_column($j['items'], 'name'));
        $this->assertSame('stored', $j['connections'][0]['source']);
        $this->assertGreaterThanOrEqual(3600, $j['connections'][0]['age_seconds']);
        $this->assertNotNull($j['connections'][0]['error']);
        $this->assertStringNotContainsString('wazuh.example.test', (string) $j['connections'][0]['error'] . json_encode($j['connections']));
    }

    public function testWithoutAStoredListTheManagerIsAskedOnceAndTheAnswerIsStored(): void
    {
        $this->seed();
        $this->h->db->execute('DELETE FROM security_wazuh_agent_snapshot');
        $this->wazuh->log = [];
        $j = $this->overview(self::SUPER, ['client_ids' => $this->a . ',' . $this->b]);
        $this->assertSame(1, $this->listCalls($this->wazuh), 'once for the connection, not once per client');
        $this->assertSame('live', $j['connections'][0]['source']);
        $this->wazuh->log = [];
        $this->overview(self::SUPER);
        $this->assertSame(0, $this->listCalls($this->wazuh));
        // without a stored list and a manager that does not answer there is an error and no list
        $this->h->db->execute('DELETE FROM security_wazuh_agent_snapshot');
        $this->wazuh->failWith = 'unreachable';
        $j = $this->overview(self::SUPER);
        $this->assertSame([], $j['items']);
        $this->assertSame('none', $j['connections'][0]['source']);
        $this->assertNotNull($j['connections'][0]['error']);
    }

    public function testTwoConnectionsAreAskedOnceEachAndKeepTheirAgentsApart(): void
    {
        $second = new FakeWazuhServer('https://wazuh2.example.test:55000', 'https://wazuh2.example.test:9200');
        $first = null;
        $this->boot(['wazuh_transport' => static function (FakeWazuhServer $w) use ($second, &$first): WazuhTransport {
            $first = $w;

            return new class($w, $second) implements WazuhTransport {
                public function __construct(private readonly FakeWazuhServer $one, private readonly FakeWazuhServer $two)
                {
                }

                public function send(WazuhRequest $request): WazuhResponse
                {
                    return str_contains($request->url, 'wazuh2.') ? $this->two->send($request) : $this->one->send($request);
                }
            };
        }]);
        $this->wazuh->addAgent('001', 'a1', '10.0.0.11', groups: ['grp-a']);
        $second->addAgent('001', 'b1', '10.0.1.11', groups: ['grp-b']);
        $this->device($this->a, 'a1', '10.0.0.11');
        $this->device($this->b, 'b1', '10.0.1.11');
        $this->createOwn($this->a);
        $this->createOwn($this->b, self::SUPER, ['manager_url' => 'https://wazuh2.example.test:55000', 'api_user' => 'wazuh-wui', 'indexer_url' => 'https://wazuh2.example.test:9200', 'indexer_user' => 'admin']);
        $this->call(self::SUPER, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->a]);
        $this->call(self::SUPER, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->b]);
        $this->wazuh->log = [];
        $second->log = [];
        $j = $this->overview(self::SUPER, ['client_ids' => $this->a . ',' . $this->b]);
        $this->assertSame(0, $this->listCalls($this->wazuh) + $this->listCalls($second));
        $this->assertCount(2, $j['connections']);
        $names = [];
        foreach ($j['items'] as $i) {
            $names[$i['client_id']][] = $i['name'];
        }
        $this->assertContains('a1', $names[$this->a] ?? []);
        $this->assertNotContains('b1', $names[$this->a] ?? []);
        $this->assertContains('b1', $names[$this->b] ?? []);
        $this->assertNotContains('a1', $names[$this->b] ?? []);
        $g = array_column($j['groups'], 'agent_count', 'name');
        $this->assertSame(1, $g['grp-a'] ?? null);
        $this->assertSame(1, $g['grp-b'] ?? null);
        // one manager down: the other still answers, the down one from its stored list
        $second->failWith = 'unreachable';
        $this->h->db->execute('UPDATE security_wazuh_agent_snapshot SET read_at = ?', [gmdate('Y-m-d H:i:s', time() - 600)]);
        $j = $this->overview(self::SUPER, ['client_ids' => $this->a . ',' . $this->b, 'refresh' => '1']);
        $src = [];
        foreach ($j['connections'] as $c) {
            $src[$c['client_ids'][0]] = [$c['source'], $c['error'] !== null];
        }
        $this->assertSame(['live', false], $src[$this->a]);
        $this->assertSame(['stored', true], $src[$this->b]);
        $this->assertContains('b1', array_column($j['items'], 'name'));
    }

    public function testManualLinkRefusesAComputerThatIsLinkedAndAnAgentThatChangedItsName(): void
    {
        $d = $this->seed();
        // a1 is linked to agent 001: linking it to agent 002 needs an unlink first
        [$s, $j] = $this->call(self::SUPER, 'POST', ['wazuh', 'devices', (string) $d['a1'], 'link'], [], ['client_id' => $this->a, 'agent_id' => '002']);
        $this->assertGreaterThanOrEqual(400, $s);
        $this->assertStringContainsString('Unlink it first', (string) json_encode($j));
        $this->assertSame('001', $this->h->db->fetchOne('SELECT agent_id FROM security_wazuh_link WHERE device_id = ?', [$d['a1']])['agent_id']);
        // an unlinked computer and an agent whose name is not the one the person chose
        $x = $this->device($this->a, 'a9', '10.0.0.99');
        [$s, $j] = $this->call(self::SUPER, 'POST', ['wazuh', 'devices', (string) $x, 'link'], [], ['client_id' => $this->a, 'agent_id' => '004', 'agent_name' => 'someone-else']);
        $this->assertGreaterThanOrEqual(400, $s);
        $this->assertStringContainsString('another computer now', (string) json_encode($j));
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE device_id = ?', [$x]));
        [$s] = $this->call(self::SUPER, 'POST', ['wazuh', 'devices', (string) $x, 'link'], [], ['client_id' => $this->a, 'agent_id' => '004', 'agent_name' => 'STRAY']);
        $this->assertSame(200, $s);
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE device_id = ?', [$x]));
    }

    public function testSuggestionsArePagedAndTheConnectionVersionIsAcceptedByPut(): void
    {
        $this->boot();
        for ($k = 1; $k <= 5; ++$k) {
            $this->wazuh->addAgent(sprintf('%03d', $k), 'dup' . $k, '10.0.0.' . (10 + $k));
            $this->device($this->a, 'dup' . $k, '10.0.0.' . (10 + $k));
            $this->device($this->b, 'dup' . $k, '10.0.1.' . (10 + $k));
        }
        $this->createGlobal();
        $this->syncAll();
        $seen = [];
        $after = 0;
        for ($page = 0; $page < 10; ++$page) {
            [$s, $j] = $this->call(self::SUPER, 'GET', ['wazuh', 'suggestions'], ['limit' => '4', 'after_id' => (string) $after]);
            $this->assertSame(200, $s);
            $this->assertLessThanOrEqual(4, count($j['items']));
            foreach ($j['items'] as $i) {
                $seen[] = $i['id'];
            }
            if ($j['next_after_id'] === null) {
                break;
            }
            $after = $j['next_after_id'];
        }
        $this->assertCount(10, $seen);
        $this->assertSame($seen, array_values(array_unique($seen)));
        $this->assertSame(422, $this->call(self::SUPER, 'GET', ['wazuh', 'suggestions'], ['limit' => '0'])[0]);
        // PUT with the version the caller read: a stale one is refused
        [$s, $row] = $this->call(self::SUPER, 'GET', ['security_integrations', 'wazuh'], ['scope' => 'global']);
        $this->assertSame(200, $s);
        $this->assertIsInt($row['version']);
        $this->assertSame(200, $this->call(self::SUPER, 'PUT', ['security_integrations', 'wazuh'], ['scope' => 'global'], ['enabled' => true, 'version' => $row['version']])[0]);
        $this->assertSame(409, $this->call(self::SUPER, 'PUT', ['security_integrations', 'wazuh'], ['scope' => 'global'], ['enabled' => true, 'version' => $row['version']])[0]);
        $this->assertSame(422, $this->call(self::SUPER, 'PUT', ['security_integrations', 'wazuh'], ['scope' => 'global'], ['enabled' => true, 'version' => 'x'])[0]);
    }

    /**
     * A manager that answers after a delay and honours the request's own time limit like the real transport does.
     */
    private function slow(int $delayMs): object
    {
        return new class($delayMs) {
            public int $delayMs;
            public int $reached = 0;
            /** @var list<?int> */
            public array $limits = [];

            public function __construct(int $d)
            {
                $this->delayMs = $d;
            }
        };
    }

    private function bootSlow(object $slow, array $options = []): void
    {
        $this->boot(['wazuh_transport' => static function (FakeWazuhServer $w) use ($slow): WazuhTransport {
            return new class($w, $slow) implements WazuhTransport {
                public function __construct(private readonly FakeWazuhServer $w, private readonly object $slow)
                {
                }

                public function send(WazuhRequest $request): WazuhResponse
                {
                    ++$this->slow->reached;
                    $this->slow->limits[] = $request->timeoutMs;
                    $d = $this->slow->delayMs;
                    if ($request->timeoutMs !== null && $d > $request->timeoutMs) {
                        usleep($request->timeoutMs * 1000);

                        throw new WazuhException('The Wazuh server did not answer in time.', WazuhException::TIMEOUT);
                    }
                    usleep($d * 1000);

                    return $this->w->send($request);
                }
            };
        }] + $options);
    }

    public function testASlowManagerEndsThePageRequestInTimeAndIsNotAskedAgainForAWhile(): void
    {
        $slow = $this->slow(0);
        $this->bootSlow($slow, ['wazuh_request_timeout' => 1, 'wazuh_auto_match_by_name' => true]);
        $this->wazuh->addAgent('001', 'a1', '10.0.0.11', groups: ['grp-a']);
        $this->device($this->a, 'a1', '10.0.0.11');
        $this->createGlobal();
        $this->syncAll();
        $this->h->db->execute('UPDATE security_wazuh_agent_snapshot SET read_at = ?', [gmdate('Y-m-d H:i:s', time() - 600)]);
        $this->h->db->execute('DELETE FROM security_wazuh_slow_origin');
        $slow->delayMs = 4000;
        $slow->reached = 0;
        $t = microtime(true);
        $j = $this->overview(self::SUPER, ['refresh' => '1']);
        $took = microtime(true) - $t;
        $this->assertLessThan(2.0, $took, 'a manager that needs 4 seconds is given up after about the 1 second limit');
        $this->assertSame(['a1'], array_column($j['items'], 'name'), 'the stored list is shown');
        $this->assertSame('stored', $j['connections'][0]['source']);
        $this->assertGreaterThanOrEqual(600, $j['connections'][0]['age_seconds']);
        $this->assertStringContainsString('in time', (string) $j['connections'][0]['error']);
        $this->assertSame(1, $slow->reached);
        $this->assertLessThanOrEqual(1000, $slow->limits[0]);
        // the next pages do not wait for it again, and do not ask it
        $t = microtime(true);
        $j = $this->overview(self::SUPER, ['refresh' => '1']);
        $this->assertLessThan(0.5, microtime(true) - $t);
        $this->assertSame(1, $slow->reached, 'not asked while it is remembered as slow');
        $this->assertSame(['a1'], array_column($j['items'], 'name'));
        // other page reads of that manager answer with a timeout result, quickly
        $t = microtime(true);
        [$s, $e] = $this->call(self::SUPER, 'GET', ['wazuh', 'groups'], ['client_id' => (string) $this->a]);
        $this->assertSame(504, $s);
        $this->assertSame('timeout', $e['code']);
        $this->assertLessThan(0.5, microtime(true) - $t);
        // once the memory is over the manager is asked again
        $this->h->db->execute('UPDATE security_wazuh_slow_origin SET until_at = ?', [gmdate('Y-m-d H:i:s', time() - 5)]);
        $slow->delayMs = 0;
        $j = $this->overview(self::SUPER, ['refresh' => '1']);
        $this->assertSame('live', $j['connections'][0]['source']);
        $this->assertGreaterThan(1, $slow->reached);
    }

    public function testThePageBudgetCoversSignInAndAnswersTogether(): void
    {
        $slow = $this->slow(400);
        $this->bootSlow($slow, ['wazuh_request_timeout' => 1, 'wazuh_slow_memory' => 0]);
        $this->wazuh->addAgent('001', 'a1', '10.0.0.11');
        $this->createGlobal();
        $this->syncAll();
        $this->h->db->execute('DELETE FROM security_wazuh_agent_snapshot');
        $slow->reached = 0;
        $slow->limits = [];
        $this->overview(self::SUPER, ['client_ids' => (string) $this->a]);   // sign-in 400 ms, then the list 400 ms: inside one second
        $this->assertGreaterThanOrEqual(2, count($slow->limits));
        $this->assertLessThanOrEqual(1000, $slow->limits[0]);
        $this->assertLessThan($slow->limits[0], $slow->limits[1], 'the second request got only what was left');
        // a limit that is too small or too large is brought into bounds
        foreach ([0 => 200, 9999 => 30000] as $given => $max) {
            $s2 = $this->slow(0);
            $this->bootSlow($s2, ['wazuh_request_timeout' => $given]);
            $this->createGlobal();
            $this->wazuh->addAgent('001', 'a1', '10.0.0.11');
            $this->call(self::SUPER, 'GET', ['wazuh', 'agents'], ['client_id' => (string) $this->a]);
            $this->assertNotEmpty($s2->limits);
            $this->assertLessThanOrEqual($max, $s2->limits[0], "option $given");
            $this->assertGreaterThan(100, $s2->limits[0]);
        }
    }

    public function testTheSyncKeepsItsLongerLimit(): void
    {
        $slow = $this->slow(1200);
        $this->bootSlow($slow, ['wazuh_request_timeout' => 1]);
        $this->wazuh->addAgent('001', 'a1', '10.0.0.11');
        $dev = $this->device($this->a, 'a1', '10.0.0.11');
        $this->createOwn($this->a);
        $this->h->db->execute('DELETE FROM security_wazuh_agent_snapshot');
        $this->h->module->wazuhManagement(true, false)?->syncAgents(\RivetCore\Security\SecuritySystemActor::instance(), $this->a);
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_wazuh_agent_snapshot'), 'a sync is not cut off by the page limit, and stores the list');
        $this->assertContains(null, $slow->limits);
        $this->assertNotNull($dev);
    }
}
