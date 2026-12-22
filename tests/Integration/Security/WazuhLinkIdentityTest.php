<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use RivetCore\Security\Migration\Migration0075WazuhConnectionHardening;
use RivetCore\Security\Wazuh\WazuhConnectionIdentity;

/** A stored agent link belongs to the connection that made it: it is ignored, purged or pruned when that connection is gone, moved or the agent vanished. */
final class WazuhLinkIdentityTest extends WazuhHardeningTestCase
{
    protected function setUp(): void
    {
        $this->boot(['wazuh_auto_match_by_name' => true]);
    }

    private function links(int $client): array
    {
        return array_map('strval', array_column($this->h->db->fetchAll('SELECT agent_id FROM security_wazuh_link WHERE client_id = ? AND suspended_at IS NULL ORDER BY agent_id', [$client]), 'agent_id'));
    }

    private function finding(int $client, string $agent, string $status = 'open'): int
    {
        $this->h->db->execute("INSERT INTO security_finding (client_id, provider, external_id, device_id, severity, kind, title, ref_url, first_seen, last_seen, status) VALUES (?, 'wazuh', ?, NULL, 'high', 'vulnerability', 't', '', ?, ?, ?)", [$client, 'agent:' . $agent . ':vulnerability', gmdate('Y-m-d H:i:s'), gmdate('Y-m-d H:i:s'), $status]);

        return (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
    }

    private function statusOf(int $id): string
    {
        return (string) $this->h->db->fetchOne('SELECT status FROM security_finding WHERE id = ?', [$id])['status'];
    }

    public function testALinkOfAClientsOwnManagerDoesNotSurviveItsRemovalAndTheCompanyWideManagerIsNotSeenThroughIt(): void
    {
        // client A's own manager: agent 001 is A's web01
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addVulnerability('001', 'High');
        $devA = $this->device($this->a, 'web01', '10.0.0.5');
        $this->assertSame(201, $this->createOwn($this->a)[0]);
        $this->syncAll();
        $this->assertSame(['001'], $this->links($this->a));
        $this->assertSame(1, $this->rows("SELECT COUNT(*) c FROM security_finding WHERE client_id = ? AND status = 'open'", [$this->a]));
        $this->assertNotSame('', (string) $this->h->db->fetchOne('SELECT connection_key FROM security_wazuh_link WHERE client_id = ?', [$this->a])['connection_key']);

        // the row is removed, A now falls back to the company-wide manager, where agent 001 is another client's server
        $this->assertSame(200, $this->call(self::SUPER, 'DELETE', ['security_integrations', 'wazuh'], ['client_id' => (string) $this->a])[0]);
        $this->assertSame([], $this->links($this->a), 'the links of the removed connection end with it');
        $this->assertSame(0, $this->rows("SELECT COUNT(*) c FROM security_finding WHERE client_id = ? AND status = 'open'", [$this->a]), 'what was imported through them is resolved');
        $this->assertSame(1, $this->rows("SELECT COUNT(*) c FROM security_finding WHERE client_id = ? AND status = 'resolved'", [$this->a]));
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_sync_state WHERE client_id = ?', [$this->a]), 'the stored sync result goes with its connection');
        $this->assertSame(201, $this->createGlobal()[0]);
        $this->syncAll();
        $this->assertSame(['001'], $this->links($this->a), 'the global manager links it again only because it really matches (same name here)');
    }

    public function testALinkFromAnotherConnectionIsIgnoredEvenWhenItIsStillInTheTable(): void
    {
        // simulate the row being replaced behind Core's back: a link with the key of a connection that no longer exists
        $this->wazuh->addAgent('001', 'victim', '10.9.9.9')->addAgent('002', 'web02', '10.0.0.6')->addVulnerability('001', 'Critical');
        $devA = $this->device($this->a, 'oldname', '10.0.0.5');
        $devB = $this->device($this->b, 'victim', '10.9.9.9');
        $this->device($this->a, 'web02', '10.0.0.6');
        $this->createGlobal();
        $this->h->db->execute("INSERT INTO security_wazuh_link (client_id, agent_id, device_id, linked_at, connection_key) VALUES (?, '001', ?, ?, '99:deadbeefdeadbeef')", [$this->a, $devA, gmdate('Y-m-d H:i:s')]);
        $this->wazuh->log = [];
        // client A reads the company-wide manager: agent 001 (client B's server) must not show up for A through the stale link
        $agents = $this->h->module->wazuhManagement()->agents(self::SUPER, $this->a);
        $this->assertSame([], array_map(static fn (array $r): string => $r['agent']->id, $agents));
        $this->syncAll();
        $this->assertSame(['002'], $this->links($this->a), 'the foreign link was ended by the sync');
        $this->assertSame(['001'], $this->links($this->b));
        $this->assertSame(0, $this->rows("SELECT COUNT(*) c FROM security_finding WHERE client_id = ? AND provider = 'wazuh' AND external_id LIKE 'agent:001:%'", [$this->a]), 'nothing of agent 001 is imported for client A');
    }

    public function testCreatingAnOwnConnectionEndsLinksMadeUnderTheCompanyWideOne(): void
    {
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addVulnerability('001', 'High');
        $this->device($this->a, 'web01', '10.0.0.5');
        $this->createGlobal();
        $this->syncAll();
        $this->assertSame(['001'], $this->links($this->a));
        $this->createOwn($this->a);
        $this->assertSame([], $this->links($this->a));
    }

    public function testChangingTheManagerAddressEndsTheLinksAndTheStoredResult(): void
    {
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5');
        $this->device($this->a, 'web01', '10.0.0.5');
        $this->createOwn($this->a);
        $this->syncAll();
        $this->assertSame(['001'], $this->links($this->a));
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_wazuh_sync_state WHERE client_id = ?', [$this->a]));
        // a change that is not an address keeps them
        $this->call(self::SUPER, 'PUT', ['security_integrations', 'wazuh'], [], ['client_id' => $this->a, 'settings' => ['api_user' => 'x'] + self::SETTINGS]);
        $this->assertSame(['001'], $this->links($this->a));
        $this->call(self::SUPER, 'PUT', ['security_integrations', 'wazuh'], [], ['client_id' => $this->a, 'settings' => ['manager_url' => 'https://wazuh2.example.test:55000'] + self::SETTINGS, 'secrets' => self::SECRETS]);
        $this->assertSame([], $this->links($this->a));
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_sync_state WHERE client_id = ?', [$this->a]));
    }

    public function testAgentsThatVanishedAreUnlinkedAndAReRegisteredAgentIsLinkedAgain(): void
    {
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addVulnerability('001', 'High');
        $this->device($this->a, 'web01', '10.0.0.5');
        $this->createOwn($this->a);
        $this->syncAll();
        $this->assertSame(['001'], $this->links($this->a));
        $f = $this->h->db->fetchOne("SELECT id FROM security_finding WHERE client_id = ? AND external_id = 'agent:001:vulnerability'", [$this->a]);
        // the agent is deleted on the manager and registered again under a new id
        $r = new \ReflectionProperty($this->wazuh, 'agents');
        $r->setValue($this->wazuh, array_values(array_filter($r->getValue($this->wazuh), static fn (array $a): bool => $a['id'] !== '001')));
        $this->wazuh->addAgent('002', 'web01', '10.0.0.5');
        $this->syncAll();
        $this->assertSame(['001'], $this->links($this->a), 'one complete read without the agent ends nothing: it must be missing several times over a day');
        $this->assertSame('open', $this->statusOf((int) $f['id']));
        $this->h->db->execute("UPDATE security_wazuh_link SET missing_count = 2, missing_since = ? WHERE agent_id = '001'", [gmdate('Y-m-d H:i:s', time() - 2 * 86400)]);
        $this->syncAll();
        $this->assertSame(['002'], $this->links($this->a), 'missing from three complete reads over more than a day: pruned, and the new agent linked');
        $this->assertSame('resolved', $this->statusOf((int) $f['id']), 'the finding of the vanished agent is resolved');
    }

    public function testUnlinkEndsTheLinkAndItsFindingsThroughTheServiceAndRest(): void
    {
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addAgent('002', 'web02', '10.0.0.6')->addVulnerability('001', 'High')->addVulnerability('002', 'High');
        $d1 = $this->device($this->a, 'web01', '10.0.0.5');
        $d2 = $this->device($this->a, 'web02', '10.0.0.6');
        $this->createOwn($this->a);
        $this->syncAll();
        $this->assertSame(['001', '002'], $this->links($this->a));
        $this->assertSame(403, $this->call(self::VIEWER, 'POST', ['wazuh', 'devices', (string) $d1, 'unlink'], [], ['client_id' => $this->a])[0]);
        $this->assertSame(404, $this->call(self::SCOPED, 'POST', ['wazuh', 'devices', (string) $this->device($this->b, 'other'), 'unlink'], [], ['client_id' => $this->b])[0], 'a client outside the scope reads like a missing one');
        [$s, $j] = $this->call(self::TECH, 'POST', ['wazuh', 'devices', (string) $d1, 'unlink'], [], ['client_id' => $this->a]);
        $this->assertSame([200, true], [$s, $j['unlinked']]);
        $this->assertSame(['002'], $this->links($this->a));
        $this->assertSame(1, $this->rows("SELECT COUNT(*) c FROM security_finding WHERE client_id = ? AND status = 'open'", [$this->a]));
        $this->assertSame(404, $this->call(self::TECH, 'POST', ['wazuh', 'devices', (string) $d1, 'unlink'], [], ['client_id' => $this->a])[0], 'nothing left to unlink');
        $this->assertTrue($this->h->module->wazuhManagement()->unlinkDevice(self::SUPER, $this->a, $d2));
    }

    public function testExistingLinksAreSettledByTheMigrationAndASecondRunChangesNothing(): void
    {
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5');
        $da = $this->device($this->a, 'web01');
        $db = $this->device($this->b, 'web02');
        $dc = $this->device($this->a, 'web03');
        $this->createOwn($this->a);                       // A has its own connection; B uses the company-wide one
        $rowId = (int) $this->h->db->fetchOne('SELECT id FROM security_integration WHERE client_id = ?', [$this->a])['id'];
        $this->h->db->execute('UPDATE security_integration SET updated_at = ? WHERE id = ?', ['2026-01-10 00:00:00', $rowId]);
        $this->h->db->execute('DELETE FROM security_wazuh_link');
        $ins = fn (int $c, string $agent, int $dev, string $at) => $this->h->db->execute("INSERT INTO security_wazuh_link (client_id, agent_id, device_id, linked_at, connection_key) VALUES (?, ?, ?, ?, '')", [$c, $agent, $dev, $at]);
        $ins($this->a, '001', $da, '2026-02-01 00:00:00');   // made after the row's last save: its own connection made it
        $ins($this->a, '009', $dc, '2025-12-01 00:00:00');   // made before: the row was replaced or moved since, nobody can say which manager it came from
        $ins($this->b, '001', $db, '2026-02-01 00:00:00');   // B has no connection of its own: made under the company-wide one, whose history is unknown
        $f1 = $this->finding($this->a, '009');
        $f2 = $this->finding($this->b, '001');
        $f3 = $this->finding($this->a, '001');

        $m = new Migration0075WazuhConnectionHardening();
        $m->up($this->h->db);
        $this->assertSame(['001'], $this->links($this->a));
        $this->assertSame(WazuhConnectionIdentity::of($rowId, self::SETTINGS['manager_url']), (string) $this->h->db->fetchOne('SELECT connection_key FROM security_wazuh_link WHERE client_id = ?', [$this->a])['connection_key']);
        $this->assertSame([], $this->links($this->b));
        $this->assertSame(['open', 'open', 'open'], [$this->statusOf($f1), $this->statusOf($f2), $this->statusOf($f3)], 'nothing is resolved: the findings keep their status, alert and ticket');
        $hidden = fn (int $id): bool => $this->h->db->fetchOne('SELECT suspended_at FROM security_finding WHERE id = ?', [$id])['suspended_at'] !== null;
        $this->assertSame([true, true, false], [$hidden($f1), $hidden($f2), $hidden($f3)], 'the findings of links that cannot be vouched for are hidden until the link is confirmed again');
        $this->assertSame(2, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE suspended_at IS NOT NULL'), 'the links are suspended, not deleted');

        $before = $this->h->db->fetchAll('SELECT * FROM security_wazuh_link ORDER BY client_id, agent_id');
        $m->up($this->h->db);
        $this->assertSame($before, $this->h->db->fetchAll('SELECT * FROM security_wazuh_link ORDER BY client_id, agent_id'));
        $this->assertSame(['open', 'open', 'open'], [$this->statusOf($f1), $this->statusOf($f2), $this->statusOf($f3)]);
    }
}
