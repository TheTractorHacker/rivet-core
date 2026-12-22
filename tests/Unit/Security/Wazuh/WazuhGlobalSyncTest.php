<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security\Wazuh;

use PHPUnit\Framework\TestCase;
use RivetCore\Security\Wazuh\WazuhConnection;
use RivetCore\Security\Wazuh\WazuhConnectionResolver;
use RivetCore\Security\Wazuh\WazuhException;
use RivetCore\Security\Wazuh\WazuhGlobalScope;
use RivetCore\Security\Wazuh\WazuhManagement;
use RivetCore\Security\SecuritySystemActor;
use RivetCore\Testing\FakeWazuhServer;
use RivetCore\Testing\InMemoryWazuhDeviceDirectory;

/** Linking the agents of one company-wide manager to the devices of several clients: only when exactly one client could own the agent. */
final class WazuhGlobalSyncTest extends TestCase
{
    private function management(FakeWazuhServer $server, InMemoryWazuhDeviceDirectory $dir, array $served, array $own = []): WazuhManagement
    {
        $conn = new WazuhConnection('https://wazuh.example.test:55000', 'wazuh-wui', 'api-pass', 'https://wazuh.example.test:9200', 'admin', 'idx-pass', 'https://dash.example.test', null);
        $resolver = new class($conn, $served, $own) implements WazuhConnectionResolver, WazuhGlobalScope {
            /** @param list<int> $served @param list<int> $own */
            public function __construct(private readonly WazuhConnection $conn, private readonly array $served, private readonly array $own)
            {
            }

            public function resolve(int $clientId): ?WazuhConnection
            {
                return $clientId > 0 ? $this->conn : null;
            }

            public function usesGlobal(int $clientId): bool
            {
                return in_array($clientId, $this->served, true);
            }

            public function servedClients(): array
            {
                return $this->served;
            }
        };

        return new WazuhManagement($resolver, $server, $dir, featureOn: static fn (string $f): bool => true, autoMatchByName: true);
    }

    public function testAnAgentIsLinkedOnlyWhenExactlyOneClientHasAMatchingDevice(): void
    {
        $server = (new FakeWazuhServer())->addAgent('001', 'web01', '10.0.0.5')->addAgent('002', 'web02', '10.0.0.6')->addAgent('003', 'shared', '10.0.9.9')->addAgent('004', 'ghost', '10.9.9.9');
        $dir = (new InMemoryWazuhDeviceDirectory())->addDevice(1, 11, 'web01')->addDevice(2, 21, 'web02')->addDevice(1, 12, 'shared')->addDevice(2, 22, 'shared');
        $m = $this->management($server, $dir, [1, 2]);

        $results = $m->syncGlobalAgents(SecuritySystemActor::instance());
        $this->assertSame(['001' => 11], $results[1]->linked);
        $this->assertSame(['002' => 21], $results[2]->linked);
        $this->assertSame([12], $results[1]->ambiguous['003'], 'a name that fits devices of two clients is ambiguous for both, and each sees only its own device ids');
        $this->assertSame([22], $results[2]->ambiguous['003']);
        $this->assertArrayHasKey('004', $results[1]->unmatched);
        $this->assertSame(['001' => 11], $dir->links(1));
        $this->assertSame(['002' => 21], $dir->links(2));

        $again = $m->syncGlobalAgents(SecuritySystemActor::instance());
        $this->assertSame([], $again[1]->linked);
        $this->assertSame(['001'], $again[1]->alreadyLinked);
    }

    public function testAgentIsReadOnceForAllClients(): void
    {
        $server = (new FakeWazuhServer())->addAgent('001', 'web01', '10.0.0.5')->addAgent('002', 'web02', '10.0.0.6');
        $dir = (new InMemoryWazuhDeviceDirectory())->addDevice(1, 11, 'web01')->addDevice(2, 21, 'web02')->addDevice(3, 31, 'other');
        $this->management($server, $dir, [1, 2, 3])->syncGlobalAgents(SecuritySystemActor::instance());
        $this->assertCount(1, array_filter($server->log, static fn (string $l): bool => preg_match('#^GET /agents(\?.*)?$#', $l) === 1));
    }

    public function testASingleClientSyncUnderTheGlobalConnectionNeverLinksAnotherClientsAgentAndHidesNames(): void
    {
        $server = (new FakeWazuhServer())->addAgent('001', 'web01', '10.0.0.5')->addAgent('002', 'web02', '10.0.0.6')->addAgent('004', 'ghost', '10.9.9.9');
        $dir = (new InMemoryWazuhDeviceDirectory())->addDevice(1, 11, 'web01')->addDevice(2, 21, 'web02');
        $r = $this->management($server, $dir, [1, 2])->syncAgents(1, 1);
        $this->assertSame(['001' => 11], $r->linked);
        $this->assertSame([], $dir->links(2), 'client 2 is untouched by client 1\'s sync');
        $this->assertSame([], $r->unmatched, 'agents that fit nothing are the fleet\'s: a client is not told their names, ids or number');
        $this->assertStringNotContainsString('web02', json_encode($r));
        $this->assertSame(['001'], array_map(static fn (array $row): string => $row['agent']->id, $this->management($server, $dir, [1, 2])->agents(1, 1)));
    }

    public function testWithoutAGlobalConnectionTheCallIsRefused(): void
    {
        $this->expectException(WazuhException::class);
        $this->management(new FakeWazuhServer(), new InMemoryWazuhDeviceDirectory(), [])->syncGlobalAgents(SecuritySystemActor::instance());
    }
}
