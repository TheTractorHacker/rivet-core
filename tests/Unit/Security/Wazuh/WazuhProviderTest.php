<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security\Wazuh;

use PHPUnit\Framework\TestCase;
use RivetCore\Security\HealthStatus;
use RivetCore\Security\Severity;
use RivetCore\Security\Wazuh\WazuhAgentMatcher;
use RivetCore\Security\Wazuh\WazuhCompatibility;
use RivetCore\Security\Wazuh\WazuhConnection;
use RivetCore\Security\Wazuh\WazuhException;
use RivetCore\Security\Wazuh\WazuhManagement;
use RivetCore\Security\Wazuh\WazuhManagerClient;
use RivetCore\Security\Wazuh\WazuhProvider;
use RivetCore\Security\SecurityAbility;
use RivetCore\Contracts\AccessDenied;
use RivetCore\Security\SecurityAudit;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Testing\FakeWazuhServer;
use RivetCore\Testing\InMemoryWazuhDeviceDirectory;
use RivetCore\Testing\StaticWazuhConnectionResolver;

final class WazuhProviderTest extends TestCase
{
    private function conn(array $o = []): WazuhConnection
    {
        return new WazuhConnection('https://wazuh.example.test:55000', $o['user'] ?? 'wazuh-wui', $o['pass'] ?? 'api-pass', 'https://wazuh.example.test:9200', 'admin', $o['ipass'] ?? 'idx-pass', 'https://dash.example.test', $o['tpl'] ?? null);
    }

    private function server(): FakeWazuhServer
    {
        return (new FakeWazuhServer())
            ->addAgent('001', 'web01', '10.0.0.5')
            ->addAgent('002', 'db01.corp.example', '10.0.0.6', 'disconnected')
            ->addAgent('003', 'lonely', '10.0.0.9');
    }

    public function testManagerClientListsAgentsWithoutTheManagerAndReusesTheToken(): void
    {
        $s = $this->server();
        $c = new WazuhManagerClient($this->conn(), $s);
        $agents = $c->agents();
        $this->assertSame(['001', '002', '003'], array_map(static fn ($a) => $a->id, $agents));
        $this->assertSame('5.0.0', $agents[0]->version);
        $this->assertSame('5.0.0', $c->version());
        $this->assertSame(1, $s->logins);
        $this->assertSame(['active' => 3, 'disconnected' => 1, 'never_connected' => 0, 'pending' => 0, 'total' => 4], $c->agentStatusSummary());
    }

    public function testASingleAgentThatTheManagerDoesNotKnowIsNullInBothAnswersWazuhMayGive(): void
    {
        $s = $this->server();
        $c = new WazuhManagerClient($this->conn(), $s);
        $this->assertSame('001', $c->agent('001')?->id);
        // Wazuh 5.0.0 as read from framework/wazuh/agent.py (not run against a real manager): 200, error 1, nothing affected, the id in failed_items with code 1701
        $this->assertNull($c->agent('099'));
        // the other answer a manager might give (the 1701 item hidden by exclude_codes): 200, error 0, nothing affected, no failed item
        $empty = new class($s) implements \RivetCore\Security\Wazuh\WazuhTransport {
            public function __construct(private readonly \RivetCore\Testing\FakeWazuhServer $inner)
            {
            }

            public function send(\RivetCore\Security\Wazuh\WazuhRequest $request): \RivetCore\Security\Wazuh\WazuhResponse
            {
                if (str_contains($request->url, 'agents_list=')) {
                    return new \RivetCore\Security\Wazuh\WazuhResponse(200, (string) json_encode(['data' => ['affected_items' => [], 'total_affected_items' => 0, 'total_failed_items' => 0, 'failed_items' => []], 'error' => 0]));
                }

                return $this->inner->send($request);
            }
        };
        $this->assertNull((new WazuhManagerClient($this->conn(), $empty))->agent('099'));
        // another failed item is a failure, never "gone"
        $other = new class($s) implements \RivetCore\Security\Wazuh\WazuhTransport {
            public function __construct(private readonly \RivetCore\Testing\FakeWazuhServer $inner)
            {
            }

            public function send(\RivetCore\Security\Wazuh\WazuhRequest $request): \RivetCore\Security\Wazuh\WazuhResponse
            {
                if (str_contains($request->url, 'agents_list=')) {
                    return new \RivetCore\Security\Wazuh\WazuhResponse(200, (string) json_encode(['data' => ['affected_items' => [], 'total_affected_items' => 0, 'total_failed_items' => 1, 'failed_items' => [['error' => ['code' => 4000, 'message' => 'Permission denied'], 'id' => ['099']]]], 'error' => 1]));
                }

                return $this->inner->send($request);
            }
        };
        $this->expectException(WazuhException::class);
        (new WazuhManagerClient($this->conn(), $other))->agent('099');
    }

    public function testExpiredTokenIsRenewedOnce(): void
    {
        $s = $this->server();
        $c = new WazuhManagerClient($this->conn(), $s);
        $c->version();
        $s->expireTokens();
        $this->assertSame('5.0.0', $c->version());
        $this->assertSame(2, $s->logins);
    }

    public function testBadCredentialsAreAnAuthErrorWithoutTheSecret(): void
    {
        $s = $this->server();
        try {
            (new WazuhManagerClient($this->conn(['pass' => 'wrong-PASSWORD']), $s))->version();
            $this->fail('expected failure');
        } catch (WazuhException $e) {
            $this->assertSame(WazuhException::AUTH, $e->getCode());
            $this->assertStringNotContainsString('wrong-PASSWORD', $e->getMessage());
        }
    }

    public function testHealthAndVersionOfTheManager(): void
    {
        $p = new WazuhProvider(new StaticWazuhConnectionResolver([1 => $this->conn()]), $this->server());
        $h = $p->health(1);
        $this->assertSame(HealthStatus::Ok, $h->status);
        $this->assertStringContainsString('supported', $h->message);
        $this->assertSame('5.0.0', $p->version(1));
        $this->assertSame(HealthStatus::Unknown, $p->health(2)->status, 'a client without a connection');
    }

    public function testHealthSaysDownWhenUnreachableOrTlsRefusedOrCredentialsBad(): void
    {
        foreach (['unreachable', 'tls'] as $mode) {
            $s = $this->server();
            $s->failWith = $mode;
            $h = (new WazuhProvider(new StaticWazuhConnectionResolver([1 => $this->conn()]), $s))->health(1);
            $this->assertSame(HealthStatus::Down, $h->status);
        }
        $h = (new WazuhProvider(new StaticWazuhConnectionResolver([1 => $this->conn(['pass' => 'nope'])]), $this->server()))->health(1);
        $this->assertSame(HealthStatus::Down, $h->status);
        $this->assertStringNotContainsString('nope', $h->message);
    }

    public function testVersionRules(): void
    {
        $mk = function (string $v): WazuhProvider {
            $s = $this->server();
            $s->apiVersion = $v;

            return new WazuhProvider(new StaticWazuhConnectionResolver([1 => $this->conn()]), $s);
        };
        $this->assertSame(HealthStatus::Down, $mk('v4.14.1')->health(1)->status, '4.x is below the minimum');
        $this->assertSame(HealthStatus::Degraded, $mk('v5.1.0')->health(1)->status, 'newer than tested');
        $this->assertSame(HealthStatus::Ok, $mk('5.0.0')->health(1)->status);
        $this->assertSame('5.0.0', WazuhCompatibility::bundled()->info()->min);
    }

    public function testDiscoverMapsALinkedDevice(): void
    {
        $dir = (new InMemoryWazuhDeviceDirectory())->addDevice(1, 7, 'web01')->addDevice(1, 8, 'db01.corp.example');
        $dir->link(1, 7, '001');
        $dir->link(1, 8, '002');
        $p = new WazuhProvider(new StaticWazuhConnectionResolver([1 => $this->conn()]), $this->server(), $dir);
        $this->assertSame(HealthStatus::Ok, $p->discover(1, 7)?->serviceHealth);
        $this->assertSame(HealthStatus::Down, $p->discover(1, 8)?->serviceHealth);
        $this->assertSame('5.0.0', $p->version(1, 7));
        $this->assertNull($p->discover(1, 99));
        $this->assertNull($p->discover(2, 7), 'another client never sees the link');
    }

    public function testMatcherLinksOnlyUnambiguousHostnameMatches(): void
    {
        $agents = (new WazuhManagerClient($this->conn(), $this->server()->addAgent('004', 'WEB01.', '10.9.9.9')->addAgent('005', 'dup', '10.1.1.1')->addAgent('006', 'ip-only', '10.2.2.2')->addAgent('007', 'clash', '10.3.3.3')))->agents();
        $devices = [
            new \RivetCore\Security\Wazuh\WazuhDeviceCandidate(1, 'web01', ['10.0.0.5']),
            new \RivetCore\Security\Wazuh\WazuhDeviceCandidate(2, 'dup', []),
            new \RivetCore\Security\Wazuh\WazuhDeviceCandidate(3, 'DUP', []),
            new \RivetCore\Security\Wazuh\WazuhDeviceCandidate(4, 'other-name', ['10.2.2.2']),
            new \RivetCore\Security\Wazuh\WazuhDeviceCandidate(5, 'clash', ['10.4.4.4']),
            new \RivetCore\Security\Wazuh\WazuhDeviceCandidate(6, 'db01.corp.example', []),
        ];
        $r = WazuhAgentMatcher::match($agents, $devices, ['002' => 6]);
        $this->assertSame(['007' => 5], $r->linked + [], 'a hostname match with no contradicting address links');
        $this->assertSame(['002'], $r->alreadyLinked);
        $this->assertSame([2, 3], $r->ambiguous['005'], 'two devices share the name');
        $this->assertSame([4], $r->ambiguous['006'], 'an address-only match is never automatic');
        $this->assertArrayHasKey('003', $r->unmatched);
        $this->assertSame([1], $r->ambiguous['001'], 'two agents of the manager have the name web01: which one is the computer cannot be told');
        $this->assertSame([1], $r->ambiguous['004']);
        $this->assertSame([], WazuhAgentMatcher::match($agents, $devices, [], ['001|1' => true, '004|1' => true, '005|2' => true])->ambiguous['001'] ?? [], 'a pair a person decided against is never offered');
    }

    public function testSyncIsIdempotentCreatesNoDeviceAndNeedsTheAbility(): void
    {
        $dir = (new InMemoryWazuhDeviceDirectory())->addDevice(1, 7, 'web01');
        $policy = new AllowUsersPolicy([10 => [SecurityAbility::MANAGE]]);
        $m = new WazuhManagement(new StaticWazuhConnectionResolver([1 => $this->conn()]), $this->server(), $dir, new SecurityAudit(), $policy, static fn (string $f): bool => true);
        $first = $m->syncAgents(10, 1);
        $this->assertSame(['001' => 7], $first->linked);
        $this->assertArrayHasKey('002', $first->unmatched);
        $second = $m->syncAgents(10, 1);
        $this->assertSame([], $second->linked);
        $this->assertSame(['001'], $second->alreadyLinked);
        $this->assertSame(1, $dir->linkCalls);
        $this->assertCount(1, $dir->candidates(1), 'no device was created');
        $this->expectException(AccessDenied::class);
        $m->syncAgents(11, 1);
    }

    public function testManagementRefusesWhenTheSwitchesAreOff(): void
    {
        $dir = (new InMemoryWazuhDeviceDirectory())->addDevice(1, 7, 'web01');
        $policy = new AllowUsersPolicy([10 => [SecurityAbility::MANAGE, SecurityAbility::WAZUH_MANAGER_EDIT]]);
        $resolver = new StaticWazuhConnectionResolver([1 => $this->conn()]);
        foreach ([null, static fn (string $f): bool => $f !== 'wazuh', static fn (string $f): bool => $f !== 'security_providers'] as $on) {
            $m = new WazuhManagement($resolver, $this->server(), $dir, new SecurityAudit(), $policy, $on);
            foreach ([fn () => $m->syncAgents(10, 1), fn () => $m->createGroup(10, 1, 'servers'), fn () => $m->assignDeviceToGroup(10, 1, 7, 'servers')] as $call) {
                try {
                    $call();
                    $this->fail('a switched-off integration must refuse');
                } catch (WazuhException $e) {
                    $this->assertSame(WazuhException::REFUSED, $e->getCode());
                }
            }
        }
        $this->assertSame(0, $dir->linkCalls);
    }

    public function testGroupChangesNeedTheManagerAbilityAndAKnownLinkedDevice(): void
    {
        $s = $this->server();
        $dir = (new InMemoryWazuhDeviceDirectory())->addDevice(1, 7, 'web01')->addDevice(1, 9, 'unlinked');
        $dir->link(1, 7, '001');
        $policy = new AllowUsersPolicy([10 => [SecurityAbility::MANAGE], 20 => [SecurityAbility::WAZUH_MANAGER_EDIT]]);
        $m = new WazuhManagement(new StaticWazuhConnectionResolver([1 => $this->conn()]), $s, $dir, new SecurityAudit(), $policy, static fn (string $f): bool => true);
        try {
            $m->createGroup(10, 1, 'servers');
            $this->fail('manage alone must not edit the manager');
        } catch (AccessDenied) {
            $this->assertNotContains('servers', $s->groupNames());
        }
        $m->createGroup(20, 1, 'servers');
        $m->assignDeviceToGroup(20, 1, 7, 'servers');
        $this->assertContains('servers', $s->agentGroups('001'));
        try {
            $m->assignDeviceToGroup(20, 1, 9, 'servers');
            $this->fail('an unlinked device has no agent');
        } catch (\InvalidArgumentException) {
            $this->assertTrue(true);
        }
        $this->expectException(\InvalidArgumentException::class);
        $m->createGroup(20, 1, '../etc');
    }

    public function testFindingsAreCountsWithDeepLinksAndNoRecordsCopied(): void
    {
        $s = $this->server();
        foreach (['Critical', 'High', 'high', 'Low'] as $sev) {
            $s->addVulnerability('001', $sev);
        }
        $s->addVulnerability('003', 'Medium')->addVulnerability('002', 'Critical'); // 002/003 are not linked
        $s->addScaCheck('001', 'failed')->addScaCheck('001', 'Failed')->addScaCheck('001', 'passed');
        $s->addFimFile('001')->addFimFile('001')->addFimFile('001');
        $dir = (new InMemoryWazuhDeviceDirectory())->addDevice(1, 7, 'web01');
        $dir->link(1, 7, '001');
        $p = new WazuhProvider(new StaticWazuhConnectionResolver([1 => $this->conn(['tpl' => 'https://dash.example.test/app/agent/{agent_id}?tab={kind}'])]), $s, $dir);
        $f = $p->events(1, new \DateTimeImmutable('2000-01-01'));
        $by = [];
        foreach ($f as $x) {
            $by[$x->kind] = $x;
        }
        $this->assertCount(3, $f);
        $this->assertSame(Severity::Critical, $by['vulnerability']->severity);
        $this->assertStringContainsString('4 vulnerabilities (1 critical, 2 high, 1 low)', $by['vulnerability']->title);
        $this->assertSame(7, $by['vulnerability']->deviceId);
        $this->assertSame('agent:001:vulnerability', $by['vulnerability']->externalId);
        $this->assertSame('https://dash.example.test/app/agent/001?tab=vulnerability', $by['vulnerability']->ref);
        $this->assertStringContainsString('2 failed SCA checks', $by['sca']->title);
        $this->assertStringContainsString('3 files', $by['fim']->title);
        foreach ($s->log as $line) {
            $this->assertStringNotContainsString('idx-pass', $line);
        }
        // only aggregations are requested, never documents
        $this->assertSame([], $p->events(2, new \DateTimeImmutable('2000-01-01')));
    }

    public function testDashboardLinkMustBeOnTheDashboardHostNotJustItsPrefix(): void
    {
        foreach (['https://dash.example.test.evil.test/x/{agent_id}', 'https://dash.example.test@evil.test/{agent_id}', 'https://dash.example.test:8443/{agent_id}'] as $tpl) {
            $this->assertSame('https://dash.example.test', \RivetCore\Security\Wazuh\WazuhFindingsSummary::link($this->conn(['tpl' => $tpl]), '001', 'sca'), $tpl);
        }
        $this->assertSame('https://DASH.example.test/x/001', \RivetCore\Security\Wazuh\WazuhFindingsSummary::link($this->conn(['tpl' => 'https://DASH.example.test/x/{agent_id}']), '001', 'sca'));
    }

    public function testFindingsEmptyWithoutIndexerOrWhenIndexerFails(): void
    {
        $s = $this->server();
        $dir = (new InMemoryWazuhDeviceDirectory())->addDevice(1, 7, 'web01');
        $dir->link(1, 7, '001');
        $noIdx = new WazuhConnection('https://wazuh.example.test:55000', 'wazuh-wui', 'api-pass');
        $this->assertSame([], (new WazuhProvider(new StaticWazuhConnectionResolver([1 => $noIdx]), $s, $dir))->events(1, new \DateTimeImmutable('2000-01-01')));
        $s->failWith = 'unreachable';
        $this->assertSame([], (new WazuhProvider(new StaticWazuhConnectionResolver([1 => $this->conn()]), $s, $dir))->events(1, new \DateTimeImmutable('2000-01-01')));
    }

    public function testValidateAndRender(): void
    {
        $p = new WazuhProvider(new StaticWazuhConnectionResolver([]), new FakeWazuhServer());
        $this->assertSame([], $p->validate(['manager_url' => 'https://m.example.test:55000', 'api_user' => 'u', 'api_password' => 'p']));
        $this->assertNotSame([], $p->validate(['manager_url' => 'http://m.example.test:55000', 'api_user' => 'u']), 'plain http is refused');
        $this->assertNotSame([], $p->validate(['manager_url' => 'https://user:pw@m.example.test', 'api_user' => 'u']));
        $this->assertNotSame([], $p->validate(['manager_url' => 'https://m.example.test', 'api_user' => 'u', 'ca_pem' => 'not a cert']));
        $this->assertNotSame([], $p->validate(['manager_url' => 'https://m.example.test', 'api_user' => 'u', 'indexer_url' => 'https://i.example.test']));
        $out = $p->render(['manager_url' => 'https://m.example.test', 'api_user' => 'u', 'api_password' => 'TOPSECRET'], 'linux');
        $this->assertStringNotContainsString('TOPSECRET', $out);
        $this->assertStringContainsString('tls_verification=on', $out);
    }

    public function testConnectionHidesItsSecrets(): void
    {
        $c = $this->conn();
        ob_start();
        var_dump($c);
        $dump = (string) ob_get_clean();
        $this->assertStringNotContainsString('api-pass', $dump);
        $this->assertStringNotContainsString('idx-pass', $dump);
        $this->expectException(\LogicException::class);
        serialize($c);
    }

    public function testConnectionFromPartsNeedsTheMandatoryParts(): void
    {
        $this->assertNull(WazuhConnection::fromParts(['manager_url' => 'https://m', 'api_user' => 'u'], []));
        $this->assertNotNull(WazuhConnection::fromParts(['manager_url' => 'https://m', 'api_user' => 'u'], ['api_password' => 'p']));
    }
}
