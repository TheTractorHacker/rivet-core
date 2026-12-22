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

    /**
     * Two managers behind one transport, each with its own delay; honours the request's time limit; $deny makes a manager refuse every sign-in.
     *
     * @return object{delay:array<string,int>,deny:array<string,bool>,reached:array<string,int>}
     */
    private function bootTwo(array $delay, array $options, ?FakeWazuhServer $second = null): object
    {
        $second ??= new FakeWazuhServer('https://wazuh2.example.test:55000', 'https://wazuh2.example.test:9200');
        $state = new class($delay) {
            /** @var array<string,bool> */
            public array $deny = [];
            /** @var array<string,int> */
            public array $reached = [];
            public ?FakeWazuhServer $second = null;

            public function __construct(public array $delay)
            {
            }
        };
        $state->second = $second;
        $this->boot(['wazuh_transport' => static function (FakeWazuhServer $w) use ($state): WazuhTransport {
            return new class($w, $state) implements WazuhTransport {
                public function __construct(private readonly FakeWazuhServer $one, private readonly object $st)
                {
                }

                public function send(WazuhRequest $request): WazuhResponse
                {
                    $which = str_contains($request->url, 'wazuh2.') ? 'b' : 'a';
                    $this->st->reached[$which] = ($this->st->reached[$which] ?? 0) + 1;
                    $d = $this->st->delay[$which] ?? 0;
                    if ($request->timeoutMs !== null && $d > $request->timeoutMs) {
                        usleep($request->timeoutMs * 1000);

                        throw new WazuhException('The Wazuh server did not answer in time.', WazuhException::TIMEOUT);
                    }
                    usleep($d * 1000);
                    if (($this->st->deny[$which] ?? false) && str_contains($request->url, '/security/user/authenticate')) {
                        return new WazuhResponse(401, '{"title":"Unauthorized"}');
                    }

                    return $which === 'b' ? $this->st->second->send($request) : $this->one->send($request);
                }
            };
        }] + $options);

        return $state;
    }

    private function twoManagers(): void
    {
        $this->wazuh->addAgent('001', 'a1', '10.0.0.11', groups: ['grp-a']);
        $this->wazuh->log = [];
        $this->device($this->a, 'a1', '10.0.0.11');
        $this->device($this->b, 'b1', '10.0.1.11');
        $this->createOwn($this->a);
        $this->createOwn($this->b, self::SUPER, ['manager_url' => 'https://wazuh2.example.test:55000', 'api_user' => 'wazuh-wui', 'indexer_url' => 'https://wazuh2.example.test:9200', 'indexer_user' => 'admin']);
    }

    public function testEachConnectionHasItsOwnBudgetAndAHealthyOneIsNeverMarkedSlow(): void
    {
        $st = $this->bootTwo(['a' => 0, 'b' => 0], ['wazuh_request_timeout' => 1]);
        $st->second->addAgent('001', 'b1', '10.0.1.11');
        $this->twoManagers();
        $this->call(self::SUPER, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->a]);
        $this->call(self::SUPER, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->b]);
        $this->h->db->execute('UPDATE security_wazuh_agent_snapshot SET read_at = ?', [gmdate('Y-m-d H:i:s', time() - 600)]);
        $this->h->db->execute('DELETE FROM security_wazuh_slow_origin');
        // A needs 600 ms per call (sign-in and list: 1.2 s, more than its second), B answers in 200 ms
        $st->delay = ['a' => 600, 'b' => 200];
        $j = $this->overview(self::SUPER, ['client_ids' => $this->a . ',' . $this->b, 'refresh' => '1']);
        $src = [];
        foreach ($j['connections'] as $c) {
            $src[$c['client_ids'][0]] = $c;
        }
        $this->assertSame('stored', $src[$this->a]['source'], 'A ran out of its own second and shows its stored list');
        $this->assertNotNull($src[$this->a]['error']);
        $this->assertSame('live', $src[$this->b]['source'], 'B got its own full second although A was slow');
        $this->assertNull($src[$this->b]['error']);
        $this->assertSame(0, $this->rows("SELECT COUNT(*) c FROM security_wazuh_slow_origin WHERE origin LIKE '%wazuh2%'"), 'a healthy manager is not marked slow');
        // B is asked as before on the next page
        $st->reached = [];
        $j = $this->overview(self::SUPER, ['client_ids' => (string) $this->b, 'refresh' => '1']);
        $this->assertSame('stored', $j['connections'][0]['source'], 'asked a moment ago: the stored list of B is young');
    }

    public function testAConnectionThatDidNotGetATurnIsNotAskedAndNotMarked(): void
    {
        $st = $this->bootTwo(['a' => 0, 'b' => 0], ['wazuh_request_timeout' => 1, 'wazuh_request_total' => 1]);
        $st->second->addAgent('001', 'b1', '10.0.1.11');
        $this->twoManagers();
        $this->call(self::SUPER, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->a]);
        $this->call(self::SUPER, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->b]);
        $this->h->db->execute('UPDATE security_wazuh_agent_snapshot SET read_at = ?', [gmdate('Y-m-d H:i:s', time() - 600)]);
        $this->h->db->execute('DELETE FROM security_wazuh_slow_origin');
        $st->delay = ['a' => 5000, 'b' => 0];   // A uses the whole request time
        $st->reached = [];
        $j = $this->overview(self::SUPER, ['client_ids' => $this->a . ',' . $this->b, 'refresh' => '1']);
        $src = [];
        foreach ($j['connections'] as $c) {
            $src[$c['client_ids'][0]] = $c;
        }
        $this->assertSame(1, $st->reached['a'] ?? 0);
        $this->assertArrayNotHasKey('b', $st->reached, 'B was not asked at all');
        $this->assertSame('stored', $src[$this->b]['source']);
        $this->assertStringContainsString('not asked', (string) $src[$this->b]['error']);
        $this->assertGreaterThan(0, $src[$this->b]['age_seconds']);
        $bKey = (string) ($this->h->db->fetchOne('SELECT connection_key k FROM security_wazuh_link WHERE client_id = ? LIMIT 1', [$this->b])['k'] ?? 'none');
        $this->assertSame(0, $this->rows("SELECT COUNT(*) c FROM security_wazuh_slow_origin WHERE origin LIKE '%wazuh2%' OR origin = ?", ['live:' . $bKey]), 'not asked is not a failure of B');
    }

    public function testAWholeLargeFleetFitsOneBudgetAndALongListIsSaidToBeCut(): void
    {
        $st = $this->bootTwo(['a' => 100], ['wazuh_request_timeout' => 5]);
        $this->createOwn($this->a);
        for ($k = 1; $k <= 5000; ++$k) {
            $this->wazuh->addAgent(sprintf('%03d', $k + 10), 'host' . $k, '10.1.' . intdiv($k, 250) . '.' . ($k % 250), groups: ['g' . ($k % 7)]);
        }
        $t = microtime(true);
        $j = $this->overview(self::SUPER, ['client_ids' => (string) $this->a, 'refresh' => '1']);
        $took = microtime(true) - $t;
        $this->assertSame('live', $j['connections'][0]['source'], 'sign-in and 10 pages of 500 agents at 100 ms each fit into 5 seconds');
        $this->assertLessThan(5.0, $took);
        $this->assertSame(5000, $j['connections'][0]['agents_total']);
        $this->assertTrue($j['connections'][0]['complete']);
        $this->assertSame(5000, $this->rows('SELECT agents_total c FROM security_wazuh_agent_snapshot'));
        // a list above the limit is stored cut and says so
        $key = (string) $this->h->db->fetchOne('SELECT connection_key k FROM security_wazuh_agent_snapshot')['k'];
        $big = [];
        for ($k = 0; $k < \RivetCore\Security\Wazuh\WazuhAgentSnapshotStore::MAX_AGENTS + 5; ++$k) {
            $big[] = new \RivetCore\Security\Wazuh\WazuhAgent(sprintf('%06d', $k + 1), 'h' . $k, null, null, 'active', null, [], null, null, null);
        }
        $store = new \RivetCore\Security\Wazuh\WazuhAgentSnapshotStore($this->h->module->sql());
        $store->write($key, $big);
        $r = $store->read($key);
        $this->assertFalse($r['complete']);
        $this->assertSame(\RivetCore\Security\Wazuh\WazuhAgentSnapshotStore::MAX_AGENTS + 5, $r['total']);
        $this->assertCount(\RivetCore\Security\Wazuh\WazuhAgentSnapshotStore::MAX_AGENTS, $r['agents']);
        $j = $this->overview(self::SUPER, ['client_ids' => (string) $this->a]);
        $this->assertFalse($j['connections'][0]['complete']);
        $this->assertStringContainsString('not complete', (string) $j['connections'][0]['error']);
    }

    public function testARefusedSignInIsNotTriedAgainForFiveMinutes(): void
    {
        $st = $this->bootTwo(['a' => 0], []);
        $this->wazuh->addAgent('001', 'a1', '10.0.0.11');
        $this->device($this->a, 'a1', '10.0.0.11');
        $this->createOwn($this->a);
        $this->call(self::SUPER, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->a]);
        $this->h->db->execute('UPDATE security_wazuh_agent_snapshot SET read_at = ?', [gmdate('Y-m-d H:i:s', time() - 600)]);
        $st->deny['a'] = true;
        $st->reached = [];
        $j = $this->overview(self::SUPER, ['client_ids' => (string) $this->a, 'refresh' => '1']);
        $this->assertSame(1, $st->reached['a'], 'one sign-in, refused');
        $this->assertStringContainsString('refused the credentials', (string) $j['connections'][0]['error']);
        $this->assertStringContainsString('5 minutes', (string) $j['connections'][0]['error']);
        $this->assertSame('stored', $j['connections'][0]['source']);
        $j = $this->overview(self::SUPER, ['client_ids' => (string) $this->a, 'refresh' => '1']);
        $this->assertSame(1, $st->reached['a'], 'no second attempt while it waits');
        $this->assertNotNull($j['connections'][0]['paused_until']);
        $this->assertStringContainsString('not asked again until', (string) $j['connections'][0]['error']);
        // a successful read ends the wait
        $this->h->db->execute('UPDATE security_wazuh_slow_origin SET until_at = ?', [gmdate('Y-m-d H:i:s', time() - 5)]);
        $st->deny['a'] = false;
        $j = $this->overview(self::SUPER, ['client_ids' => (string) $this->a, 'refresh' => '1']);
        $this->assertSame('live', $j['connections'][0]['source']);
    }

    public function testTwoRefreshesAtOnceReadOnceAndTheOtherShowsTheStoredList(): void
    {
        $this->seed();
        $this->h->db->execute('UPDATE security_wazuh_agent_snapshot SET read_at = ?', [gmdate('Y-m-d H:i:s', time() - 600)]);
        $key = (string) $this->h->db->fetchOne('SELECT connection_key k FROM security_wazuh_agent_snapshot')['k'];
        // another process holds the read lock of this connection
        $other = new \mysqli((string) getenv('RIVETCORE_TEST_DB_HOST'), (string) getenv('RIVETCORE_TEST_DB_USER'), (string) getenv('RIVETCORE_TEST_DB_PASS'), (string) getenv('RIVETCORE_TEST_DB_NAME'), (int) getenv('RIVETCORE_TEST_DB_PORT'));
        $name = 'rivetcore_wazuh_list:' . sha1((string) getenv('RIVETCORE_TEST_DB_NAME') . ':' . $key);
        $got = $other->query("SELECT GET_LOCK('" . $name . "', 0) AS g")->fetch_assoc();
        $this->assertSame('1', (string) $got['g']);
        $this->wazuh->log = [];
        $j = $this->overview(self::SUPER, ['refresh' => '1']);
        $this->assertSame(0, $this->listCalls($this->wazuh), 'the second person does not read');
        $this->assertSame('stored', $j['connections'][0]['source']);
        $this->assertSame(['a1', 'a2', 'b1'], array_column($j['items'], 'name'));
        $other->query("SELECT RELEASE_LOCK('" . $name . "')");
        $other->close();
        $j = $this->overview(self::SUPER, ['refresh' => '1']);
        $this->assertSame('live', $j['connections'][0]['source']);
    }

    public function testASyncThatFailedIsSaidOnTheStoredList(): void
    {
        $this->seed();
        $this->h->db->execute("UPDATE security_wazuh_sync_state SET last_attempt_at = ?, last_error = 'The Wazuh server could not be reached.' WHERE client_id = 0", [gmdate('Y-m-d H:i:s', time() + 5)]);
        $j = $this->overview(self::SUPER);
        $this->assertSame('stored', $j['connections'][0]['source']);
        $this->assertStringContainsString('last sync failed', (string) $j['connections'][0]['error']);
    }

    public function testARemovedConnectionTakesItsStoredListWithIt(): void
    {
        $this->seed();
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_wazuh_agent_snapshot'));
        $this->assertSame(200, $this->call(self::SUPER, 'DELETE', ['security_integrations', 'wazuh'], ['scope' => 'global'])[0]);
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_agent_snapshot'));
    }

    public function testLinkingByHandReplacesALinkWhoseAgentIsGoneAndSyncAndLinkAreNotBudgeted(): void
    {
        $st = $this->bootTwo(['a' => 0], ['wazuh_request_timeout' => 1]);
        $this->wazuh->addAgent('001', 'a1', '10.0.0.11');
        $dev = $this->device($this->a, 'a1', '10.0.0.11');
        $this->createOwn($this->a);
        $this->call(self::SUPER, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->a]);
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE device_id = ?', [$dev]));
        // the computer enrolled again: agent 001 is gone from the manager, 002 is the same computer
        $this->wazuh->removeAgent('001');
        $this->wazuh->addAgent('002', 'a1-again', '10.0.0.11');
        // the sync and the link by hand are not cut off by the one second page budget
        $st->delay = ['a' => 700];
        [$s, $j] = $this->call(self::SUPER, 'POST', ['wazuh', 'devices', (string) $dev, 'link'], [], ['client_id' => $this->a, 'agent_id' => '002', 'agent_name' => 'a1-again']);
        $this->assertSame(200, $s, (string) json_encode($j));
        $this->assertSame(['002'], array_column($this->h->db->fetchAll('SELECT agent_id FROM security_wazuh_link WHERE device_id = ?', [$dev]), 'agent_id'));
        $this->assertSame(0, $this->rows("SELECT COUNT(*) c FROM security_wazuh_suggestion WHERE state = 'rejected'"), 'no rejection is stored for the old agent');
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->a])[0]);
        // an agent that is still there is not replaced
        $this->wazuh->addAgent('003', 'other', '10.0.0.12');
        [$s, $j] = $this->call(self::SUPER, 'POST', ['wazuh', 'devices', (string) $dev, 'link'], [], ['client_id' => $this->a, 'agent_id' => '003']);
        $this->assertGreaterThanOrEqual(400, $s);
        $this->assertStringContainsString('Unlink it first', (string) json_encode($j));
    }

    public function testARefusedLinkByHandKeepsTheOldLink(): void
    {
        $this->bootTwo(['a' => 0], ['wazuh_request_timeout' => 1]);
        $this->wazuh->addAgent('001', 'a1', '10.0.0.11');
        $this->wazuh->addAgent('003', 'a3', '10.0.0.13');
        $d1 = $this->device($this->a, 'a1', '10.0.0.11');
        $d3 = $this->device($this->a, 'a3', '10.0.0.13');
        $this->createOwn($this->a);
        $this->call(self::SUPER, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->a]);
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE device_id = ? AND agent_id = ?', [$d1, '001']));
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE device_id = ? AND agent_id = ?', [$d3, '003']));
        // the first computer's agent is gone from the manager; the person chooses an agent that belongs to the other computer
        $this->wazuh->removeAgent('001');
        [$s, $j] = $this->call(self::SUPER, 'POST', ['wazuh', 'devices', (string) $d1, 'link'], [], ['client_id' => $this->a, 'agent_id' => '003']);
        $this->assertGreaterThanOrEqual(400, $s);
        $this->assertStringContainsString('linked to another computer', (string) json_encode($j));
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE device_id = ? AND agent_id = ?', [$d1, '001']), 'the refusal did not end the old link');
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE device_id = ? AND agent_id = ?', [$d3, '003']));
    }

    public function testAConnectionThatGotOnlyTheEndOfTheCapIsNeitherMarkedNorPaused(): void
    {
        $st = $this->bootTwo(['a' => 0, 'b' => 0], ['wazuh_request_timeout' => 1, 'wazuh_request_total' => 1]);
        $st->second->addAgent('001', 'b1', '10.0.1.11');
        $this->twoManagers();
        $this->call(self::SUPER, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->a]);
        $this->call(self::SUPER, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->b]);
        $this->h->db->execute('UPDATE security_wazuh_agent_snapshot SET read_at = ?', [gmdate('Y-m-d H:i:s', time() - 600)]);
        $this->h->db->execute('DELETE FROM security_wazuh_slow_origin');
        $st->delay = ['a' => 400, 'b' => 5000];   // A answers in 0.8 s of the 1 s cap; B has 0.2 s left and does not answer
        $j = $this->overview(self::SUPER, ['client_ids' => $this->a . ',' . $this->b, 'refresh' => '1']);
        $src = [];
        foreach ($j['connections'] as $c) {
            $src[$c['client_ids'][0]] = $c;
        }
        $this->assertSame('stored', $src[$this->b]['source']);
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_slow_origin'), 'a cut-short wait marks nothing and pauses nothing');
        $this->assertNull($src[$this->b]['paused_until']);
    }
}
