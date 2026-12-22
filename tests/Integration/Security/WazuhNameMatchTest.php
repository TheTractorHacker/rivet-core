<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

/**
 * With a company-wide connection a host name alone does not decide which client owns an agent: by default a name match is a suggestion that an administrator
 * confirms (or a Wazuh group mapped to a client decides); an edition that is one company switches automatic matching on, and even then only a name that exists
 * once in the whole company links.
 */
final class WazuhNameMatchTest extends WazuhHardeningTestCase
{
    private function links(): array
    {
        $out = [];
        foreach ($this->h->db->fetchAll('SELECT client_id, agent_id, device_id FROM security_wazuh_link ORDER BY agent_id') as $r) {
            $out[(string) $r['agent_id']] = [(int) $r['client_id'], (int) $r['device_id']];
        }

        return $out;
    }

    public function testByDefaultANameMatchUnderTheCompanyWideConnectionIsOnlyASuggestion(): void
    {
        $this->boot();
        $this->wazuh->addAgent('001', 'DC01', '10.0.0.5');
        $devA = $this->device($this->a, 'dc01', '10.0.0.5');
        $this->createGlobal();
        $this->syncAll();
        $this->assertSame([], $this->links(), 'a computer of the same name must not become client A\'s without a person');

        [$s, $j] = $this->call(self::SUPER, 'GET', ['wazuh', 'suggestions']);
        $this->assertSame(200, $s);
        $this->assertSame([['001', $this->a, $devA]], array_map(static fn (array $r): array => [$r['agent_id'], $r['client_id'], $r['device_id']], $j['items']));
        $id = $j['items'][0]['id'];

        // reject: it stays rejected and is not offered again
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'suggestions', (string) $id, 'reject'])[0]);
        $this->syncAll();
        $this->assertSame([], $this->call(self::SUPER, 'GET', ['wazuh', 'suggestions'])[1]['items']);
        $this->assertSame([], $this->links());
        $this->assertSame(404, $this->call(self::SUPER, 'POST', ['wazuh', 'suggestions', (string) $id, 'reject'])[0]);
        $this->assertSame([$id], array_column($this->call(self::SUPER, 'GET', ['wazuh', 'suggestions'], ['state' => 'rejected'])[1]['items'], 'id'), 'the decision is listed');
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'suggestions', (string) $id, 'confirm'])[0], 'only a person changing their mind lifts a decision');
        $this->assertSame(['001'], array_column($this->h->db->fetchAll('SELECT agent_id FROM security_wazuh_link'), 'agent_id'));
    }

    public function testAnAdministratorCanConfirmASuggestion(): void
    {
        $this->boot();
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addVulnerability('001', 'High');
        $dev = $this->device($this->a, 'web01', '10.0.0.5');
        $this->createGlobal();
        $this->syncAll();
        $id = $this->call(self::SUPER, 'GET', ['wazuh', 'suggestions'])[1]['items'][0]['id'];
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'suggestions', (string) $id, 'confirm'])[0]);
        $this->assertSame(['001' => [$this->a, $dev]], $this->links());
        $this->assertNotSame('', (string) $this->h->db->fetchOne('SELECT connection_key FROM security_wazuh_link')['connection_key']);
        $this->assertSame([], $this->call(self::SUPER, 'GET', ['wazuh', 'suggestions'])[1]['items']);
        $this->syncAll();
        $this->assertSame(1, $this->rows("SELECT COUNT(*) c FROM security_finding WHERE client_id = ? AND provider = 'wazuh'", [$this->a]), 'the confirmed link imports findings for its own client');
    }

    public function testOnlyAnAdministratorCanListConfirmRejectOrMap(): void
    {
        $this->boot();
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5');
        $this->device($this->a, 'web01', '10.0.0.5');
        $this->createGlobal();
        $this->syncAll();
        $id = (string) $this->call(self::SUPER, 'GET', ['wazuh', 'suggestions'])[1]['items'][0]['id'];
        foreach ([self::TECH, self::MANAGER, self::SCOPED, self::VIEWER] as $user) {
            $this->assertSame(403, $this->call($user, 'GET', ['wazuh', 'suggestions'])[0], "list by $user");
            $this->assertSame(403, $this->call($user, 'POST', ['wazuh', 'suggestions', $id, 'confirm'])[0], "confirm by $user");
            $this->assertSame(403, $this->call($user, 'POST', ['wazuh', 'suggestions', $id, 'reject'])[0], "reject by $user");
            $this->assertSame(403, $this->call($user, 'PUT', ['wazuh', 'group_mappings', 'g1'], [], ['client_id' => $this->a])[0], "map by $user");
            $this->assertSame(403, $this->call($user, 'GET', ['wazuh', 'group_mappings'])[0], "read mapping by $user");
        }
        $this->assertSame([], $this->links());
        $this->assertSame(200, $this->call(self::SUPER, 'PUT', ['wazuh', 'group_mappings', 'g1'], [], ['client_id' => $this->a])[0]);
        $this->assertSame(['g1' => $this->a], (array) $this->call(self::SUPER, 'GET', ['wazuh', 'group_mappings'])[1]['items']);
        $this->assertSame(200, $this->call(self::SUPER, 'PUT', ['wazuh', 'group_mappings', 'g1'], [], ['client_id' => null])[0]);
        $this->assertSame(422, $this->call(self::SUPER, 'PUT', ['wazuh', 'group_mappings', 'g1'], [], ['client_id' => -3])[0]);
    }

    public function testAMappedGroupDecidesTheClientEvenWhenTheNameFitsTwoClients(): void
    {
        $this->boot();
        $this->wazuh->addAgent('001', 'shared', '10.0.0.5', 'active', 'Wazuh v5.0.0', ['client-a'])->addAgent('002', 'shared2', '10.0.0.6', 'active', 'Wazuh v5.0.0', ['client-a']);
        $devA = $this->device($this->a, 'shared', '10.0.0.5');
        $this->device($this->b, 'shared', '10.0.1.5');
        $this->device($this->b, 'shared2', '10.0.1.6');   // agent 002's name exists only in B: its group says A, so it links nowhere
        $this->createGlobal();
        $this->call(self::SUPER, 'PUT', ['wazuh', 'group_mappings', 'client-a'], [], ['client_id' => $this->a]);
        $this->syncAll();
        $this->assertSame(['001' => [$this->a, $devA]], $this->links());
    }

    public function testAutomaticMatchingLinksOnlyANameThatExistsOnceInTheWholeCompany(): void
    {
        $this->boot(['wazuh_auto_match_by_name' => true]);
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addAgent('002', 'dup', '10.0.0.6')->addAgent('003', 'owned', '10.0.0.7')->addAgent('004', 'twice', '10.0.0.8');
        $devA = $this->device($this->a, 'web01', '10.0.0.5');
        $this->device($this->a, 'dup', '10.0.0.6');
        $this->device($this->b, 'dup', '10.0.1.6');
        $this->device($this->a, 'owned', '10.0.0.7');
        $this->device($this->b, 'owned', '10.0.1.7');
        $this->device($this->a, 'twice', '10.0.0.8');
        $this->device($this->a, 'twice', '10.0.0.9');
        $this->createGlobal();
        $this->syncAll();
        $this->assertSame(['001' => [$this->a, $devA]], array_intersect_key($this->links(), ['001' => 1, '002' => 1, '003' => 1, '004' => 1]), 'dup (two clients) and twice (two computers of one client) are not linked');

        // client B opts out of the company-wide connection (a row of its own, switched off): it is not served any more, but its computers still count for "unique in the company"
        $this->device($this->a, 'solo', '10.0.0.20');
        $this->device($this->b, 'solo', '10.0.1.20');
        $this->wazuh->addAgent('005', 'solo', '10.0.0.20');
        $this->createOwn($this->b);
        $this->call(self::SUPER, 'PUT', ['security_integrations', 'wazuh'], [], ['client_id' => $this->b, 'enabled' => false]);
        $this->syncAll();
        $this->assertSame(['001' => [$this->a, $devA]], $this->links(), 'a name that is also a computer of the client that opted out is not unique either');
    }
}
