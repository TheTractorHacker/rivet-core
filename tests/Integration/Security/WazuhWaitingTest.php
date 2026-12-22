<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

/**
 * After a manager was rebuilt its ids may belong to other computers (client b's machines enrolled first and got 001 to 003). A run for ONE client of the
 * company-wide connection never changes identities or the hold, but it checks them: an agent that is not the one its link was made with is not read, by the sync
 * or by any other reader that goes by the linked agent id. A run of the whole connection and an administrator's accept then put everything right.
 */
final class WazuhWaitingTest extends WazuhHardeningTestCase
{
    /** @var array<string,int> */
    private array $dev = [];

    private function rebuilt(): void
    {
        $this->boot(['wazuh_auto_match_by_name' => true]);
        $this->createGlobal();
        $names = ['a1' => $this->a, 'a2' => $this->a, 'a3' => $this->a, 'b1' => $this->b, 'b2' => $this->b, 'b3' => $this->b];
        $i = 0;
        foreach ($names as $n => $c) {
            ++$i;
            $id = sprintf('%03d', $i);
            $this->wazuh->addAgent($id, $n, '10.0.0.' . (10 + $i), groups: ['grp-' . $n])->addVulnerability($id, 'High');
            $this->dev[$n] = $this->device($c, $n, '10.0.0.' . (10 + $i));
        }
        $this->h->module->wazuhSync(true)->run();
        $this->assertSame(3, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE client_id = ? AND suspended_at IS NULL', [$this->a]));
        $this->h->module->wazuhProvider()->discover($this->a, $this->dev['a1']);   // warm the provider's short cache with the old list
        // rebuilt: the computers of client b enrol first and get ids 001 to 003, client a's follow; b's critical findings are on the manager now
        for ($k = 1; $k <= 6; ++$k) {
            $this->wazuh->removeAgent(sprintf('%03d', $k));
        }
        foreach (['b1', 'b2', 'b3', 'a1', 'a2', 'a3'] as $k => $n) {
            $id = sprintf('%03d', $k + 1);
            $this->wazuh->addAgent($id, $n, '10.9.9.' . ($k + 1), groups: ['grp-' . $n], registeredAt: '2026-12-20T00:00:00Z')->addVulnerability($id, 'Critical');
        }
    }

    /** @return list<array<string,mixed>> */
    private function findingsOf(int $client): array
    {
        return $this->h->db->fetchAll('SELECT id, external_id, severity, status, title, last_seen, suspended_at FROM security_finding WHERE client_id = ? ORDER BY id', [$client]);
    }

    private function leaksOfB(string $json): bool
    {
        return (bool) preg_match('/\bb[123]\b|10\.9\.9\.[123]|grp-b/', $json);
    }

    /** Every reader that goes by the linked agent id: nothing of the other client's computers, and no change on the manager. */
    private function readersLeakNothing(string $when, int $waiting): void
    {
        $this->wazuh->log = [];
        [$s, $j] = $this->call(self::SUPER, 'GET', ['wazuh', 'agents'], ['client_id' => (string) $this->a]);
        $this->assertSame(200, $s, $when);
        $this->assertFalse($this->leaksOfB((string) json_encode($j)), "$when: the client's agent list");
        $this->assertSame([], $j['items'] ?? [], $when);
        // a person who may see only this client
        [$s, $j] = $this->call(self::VIEWER, 'GET', ['wazuh', 'agents'], ['client_id' => (string) $this->a]);
        $this->assertFalse($this->leaksOfB((string) json_encode($j)), "$when: the agent list for a person limited to the client");
        [$s, $j] = $this->call(self::SUPER, 'GET', ['wazuh', 'groups'], ['client_id' => (string) $this->a]);
        $this->assertSame(200, $s, $when);
        $this->assertFalse($this->leaksOfB((string) json_encode($j)), "$when: the groups of the client");
        $this->assertSame([], $j['items'] ?? [], $when);
        [$s] = $this->call(self::SUPER, 'POST', ['wazuh', 'groups', 'plain', 'assign'], [], ['client_id' => $this->a, 'device_id' => $this->dev['a1']]);
        $this->assertGreaterThanOrEqual(400, $s, "$when: group assignment");
        $this->assertSame([], array_values(array_filter($this->wazuh->log, static fn (string $l): bool => str_contains($l, '/001/') || str_contains($l, 'PUT'))), "$when: nothing was changed on agent 001");
        $p = $this->h->module->wazuhProvider();
        $this->assertNull($p->discover($this->a, $this->dev['a1']), "$when: device page state");
        $this->assertNull($p->version($this->a, $this->dev['a1']), "$when: device page version");
        $this->assertStringContainsString('No Wazuh agent', $p->health($this->a, $this->dev['a1'])->message, "$when: device page health");
        $this->assertSame([], $p->events($this->a, new \DateTimeImmutable('2000-01-01T00:00:00Z')), "$when: live query for findings");
        $this->assertCount($waiting, $p->lastWaiting(), $when);
        $this->assertFalse($this->leaksOfB((string) json_encode((new \RivetCore\Security\SecurityOverviewService($this->h->module->sql(), $this->h->policy))->deviceSecurity(self::SUPER, $this->a, $this->dev['a1']))), "$when: the device page of the security overview");
    }

    public function testASingleClientRunBeforeAnyFullRunReadsNothingOfTheOtherClientAndAFullRunAndAcceptPutItRight(): void
    {
        $this->rebuilt();
        $a = $this->findingsOf($this->a);
        $b = $this->findingsOf($this->b);
        $this->assertCount(3, $a);
        $this->assertNotContains('critical', array_column($a, 'severity'), 'a\'s findings are the old ones, not the manager\'s new critical ones');

        $this->h->clock->advance(61);   // the provider's short cache of the agent list has run out
        $this->readersLeakNothing('before any run', 3);
        $this->assertNull($this->h->module->wazuhManagement()->hold(0), 'looking changes nothing');
        $this->assertSame(3, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE client_id = ? AND suspended_at IS NULL AND agent_name IN (?, ?, ?)', [$this->a, 'a1', 'a2', 'a3']));

        // a run for one client judges the whole connection: all six changed, so it is held and imports nothing
        [$s, $r] = $this->call(self::SUPER, 'POST', ['wazuh', 'sync_now'], [], ['client_id' => $this->a]);
        $this->assertSame([200, 'held', 3], [$s, $r['reason'] ?? '', $r['waiting']], 'the answer says how many wait');
        $this->assertSame(0, $r['findings'], 'nothing was imported');
        $this->assertSame(0, $r['resolved']);
        $this->assertSame($a, $this->findingsOf($this->a), 'a\'s old findings are neither updated nor resolved');
        $this->assertSame($b, $this->findingsOf($this->b), 'and b\'s were not touched');
        $this->assertNotNull($this->h->module->wazuhManagement()->hold(0));
        $this->assertSame(3, $this->h->module->wazuhManagement()->syncState(self::SUPER, $this->a)['waiting_for_full_sync']);
        $this->readersLeakNothing('during the hold', 3);

        $this->h->module->wazuhSync(true)->run();
        $this->assertSame($a, $this->findingsOf($this->a), 'the whole connection stays held too');

        // accepting: nothing is taken over by id; everything waits for a person, hidden and counted, and nothing of b is in a
        [$s, $j] = $this->call(self::SUPER, 'POST', ['wazuh', 'accept_rebuild'], [], ['client_id' => 0]);
        $this->assertSame([200, 0, 6], [$s, $j['adopted'], $j['waiting']]);
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE suspended_at IS NULL'));
        $this->assertSame(['hidden_links' => 3, 'findings_hidden' => 3, 'missing_agents' => 0], $this->h->module->wazuhManagement()->hiddenCounts(self::SUPER, $this->a));
        foreach ($this->findingsOf($this->a) as $i => $f) {
            $this->assertNotNull($f['suspended_at'], 'a\'s old findings are hidden, not shown as b\'s');
            $this->assertSame($a[$i]['severity'], $f['severity']);
            $this->assertSame($a[$i]['last_seen'], $f['last_seen']);
        }
        $this->h->module->sql()->run("DELETE FROM security_job_run WHERE name LIKE 'wazuh_sync_%'");
        [$s, $r] = $this->call(self::SUPER, 'POST', ['wazuh', 'sync_now'], [], ['client_id' => $this->a]);
        $this->assertSame(200, $s);
        $this->assertSame(0, $r['waiting'] ?? 0);
        $this->assertSame(0, $this->h->module->wazuhManagement()->syncState(self::SUPER, $this->a)['waiting_for_full_sync']);
        $this->readersLeakNothing('after accepting', 0);
        $ov = $this->call(self::SUPER, 'GET', ['security'], ['client_id' => (string) $this->a])[1];
        $this->assertSame($this->rows("SELECT COUNT(*) c FROM security_finding WHERE client_id = ? AND status = 'open'", [$this->a]), $ov['findings']['open_total'] + $ov['findings']['hidden']);
        $this->assertSame(0, $ov['coverage']['devices_covered']);
    }

    public function testANewLinkByNameIsStillAllowedInASingleClientRun(): void
    {
        $this->boot(['wazuh_auto_match_by_name' => true]);
        $this->createGlobal();
        $this->wazuh->addAgent('001', 'fresh1', '10.0.0.31');
        $dev = $this->device($this->a, 'fresh1', '10.0.0.31');
        [$s, $r] = $this->call(self::SUPER, 'POST', ['wazuh', 'sync_now'], [], ['client_id' => $this->a]);
        $this->assertSame(200, $s);
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE client_id = ? AND device_id = ? AND suspended_at IS NULL', [$this->a, $dev]));
        $this->assertArrayNotHasKey('waiting', $r);
    }
}
