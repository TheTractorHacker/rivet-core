<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use RivetCore\Security\Migration\Migration0075WazuhConnectionHardening;
use RivetCore\Security\SecurityAlerter;
use RivetCore\Security\SecurityIntegrationException;
use RivetCore\Security\Wazuh\WazuhException;
use RivetCore\Security\Wazuh\WazuhRequest;
use RivetCore\Security\Wazuh\WazuhResponse;
use RivetCore\Security\Wazuh\WazuhTransport;
use RivetCore\Testing\FakeWazuhServer;

/**
 * What the Wazuh sync does when it is not sure (principles: never look better than we know; never resolve because data is missing; never end a link without an
 * audit entry or for many computers at once without a person; every state that hides something has a way back), and one month of ordinary life as proof.
 */
final class WazuhDoubtTest extends WazuhHardeningTestCase
{
    private ?\Closure $tamper = null;

    private function boots(array $options = []): void
    {
        $this->boot($options + ['wazuh_transport' => function (FakeWazuhServer $fake): WazuhTransport {
            $me = $this;

            return new class($fake, static fn (): ?\Closure => $me->tamper) implements WazuhTransport {
                public function __construct(private readonly FakeWazuhServer $inner, private readonly \Closure $tamper)
                {
                }

                public function send(WazuhRequest $request): WazuhResponse
                {
                    $r = $this->inner->send($request);
                    $t = ($this->tamper)();

                    return $t === null ? $r : $t($request->url, $r);
                }
            };
        }]);
    }

    /** The real wiring (state store included), as the scheduler runs it. */
    private function sync(): array
    {
        return $this->h->module->wazuhSync(true)->run();
    }

    /** @return list<string> */
    private function active(int $client): array
    {
        return array_map('strval', array_column($this->h->db->fetchAll('SELECT agent_id FROM security_wazuh_link WHERE client_id = ? AND suspended_at IS NULL ORDER BY agent_id', [$client]), 'agent_id'));
    }

    private function row(int $id): array
    {
        return $this->h->db->fetchOne('SELECT * FROM security_finding WHERE id = ?', [$id]) ?? [];
    }

    private function findingOf(string $agent, string $kind = 'vulnerability'): array
    {
        return $this->h->db->fetchOne('SELECT * FROM security_finding WHERE client_id = ? AND external_id = ?', [$this->a, 'agent:' . $agent . ':' . $kind]) ?? [];
    }

    private function legacyLink(string $agent, string $host, int $device, string $severity = 'critical'): int
    {
        $this->h->db->execute("INSERT INTO security_wazuh_link (client_id, agent_id, device_id, linked_at, connection_key) VALUES (?, ?, ?, ?, '')", [$this->a, $agent, $device, '2020-01-01 00:00:00']);
        $now = gmdate('Y-m-d H:i:s');
        $this->h->db->execute("INSERT INTO security_finding (client_id, provider, external_id, device_id, severity, kind, title, ref_url, first_seen, last_seen, status) VALUES (?, 'wazuh', ?, ?, ?, 'vulnerability', 't', '', ?, ?, 'open')", [$this->a, 'agent:' . $agent . ':vulnerability', $device, $severity, $now, $now]);
        $f = (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
        $this->h->db->execute("INSERT INTO security_alert_state (client_id, dedupe_key, episode, kind, provider, finding_id, severity, alert_id, opened_at) VALUES (?, ?, 1, 'finding', 'wazuh', ?, 'error', 77, ?)", [$this->a, 'finding:' . $f, $f, $now]);

        return $f;
    }

    /** @return array<string,mixed> the overview of client a as an administrator sees it */
    private function overview(): array
    {
        [$s, $j] = $this->call(self::SUPER, 'GET', ['security'], ['client_id' => (string) $this->a]);
        $this->assertSame(200, $s);

        return $j;
    }

    /** What is shown plus what is hidden is what is known, and coverage is what is linked, present and not hidden. */
    private function consistent(string $step): void
    {
        $ov = $this->overview();
        $known = $this->rows("SELECT COUNT(*) c FROM security_finding WHERE client_id = ? AND status = 'open'", [$this->a]);
        $this->assertSame($known, $ov['findings']['open_total'] + $ov['findings']['hidden'], "$step: findings shown + hidden = known");
        $this->assertSame(
            $this->rows('SELECT COUNT(*) c FROM endpoint_agent_devices d WHERE d.client_id = ? AND EXISTS (SELECT 1 FROM security_wazuh_link l WHERE l.client_id = d.client_id AND l.device_id = d.device_id AND l.suspended_at IS NULL AND l.missing_count = 0)', [$this->a]),
            $ov['coverage']['devices_covered'],
            "$step: coverage counts only links that are active and present"
        );
        $this->assertSame($this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE client_id = ? AND suspended_at IS NOT NULL', [$this->a]), $ov['coverage']['hidden']['hidden_links'], "$step: hidden links are counted");
        $this->assertSame($this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE client_id = ? AND suspended_at IS NULL AND missing_count > 0', [$this->a]), $ov['coverage']['hidden']['missing_agents'], "$step: missing agents are counted");
    }

    // ------------------------------------------------------------------ N1: hidden is counted, not covered, and has a way back

    public function testAHiddenLinkIsNotCoveredIsCountedAndAnAdministratorCanRestoreIt(): void
    {
        $this->boots();   // automatic name matching off: nothing restores it by itself
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addVulnerability('001', 'Critical');
        $dev = $this->device($this->a, 'web01', '10.0.0.5');
        $this->createGlobal();
        $f = $this->legacyLink('001', 'web01', $dev);
        (new Migration0075WazuhConnectionHardening())->up($this->h->db);
        $this->sync();
        $this->assertSame([], $this->active($this->a));
        $ov = $this->overview();
        $this->assertSame([0, 1, 0], [$ov['coverage']['devices_covered'], $ov['findings']['hidden'], $ov['findings']['open_total']], 'a hidden critical is not "0 findings and 100% covered"');
        $this->assertSame(['hidden_links' => 1, 'findings_hidden' => 1, 'missing_agents' => 0], $ov['coverage']['hidden']);
        $this->consistent('hidden');
        // the viewer of the client gets the numbers, not the content
        $this->assertSame(['hidden_links' => 1, 'findings_hidden' => 1, 'missing_agents' => 0], $this->call(self::VIEWER, 'GET', ['security_state', 'devices'], ['client_id' => (string) $this->a])[1]['coverage']['hidden']);
        $this->assertSame(403, $this->call(self::VIEWER, 'GET', ['wazuh', 'hidden_links'])[0]);
        $state = $this->h->module->wazuhManagement()->syncState(self::VIEWER, $this->a);
        $this->assertSame([1, 1], [$state['hidden_links'], $state['findings_hidden']], 'the sync state says so too');
        // the old alert stays open: nothing hidden is a reason to close it
        $alerter = new SecurityAlerter($this->h->module->sql(), $this->h->module->settings(), $this->h->bridge, null, 31536000, 1, 0);
        $alerter->run();
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_alert_state WHERE resolved_at IS NULL AND alert_id = 77'));
        // the device page says what is hidden
        $this->assertTrue((new \RivetCore\Security\SecurityOverviewService($this->h->module->sql(), null))->deviceSecurity(self::SUPER, $this->a, $dev)['hidden']['hidden_link']);
        // the administrator's list, and the way back
        [$s, $j] = $this->call(self::SUPER, 'GET', ['wazuh', 'hidden_links']);
        $this->assertSame([200, [[$this->a, $dev, '001', 'migration', 1]]], [$s, array_map(static fn (array $i): array => [$i['client_id'], $i['device_id'], $i['agent_id'], $i['reason'], $i['findings_hidden']], $j['items'])]);
        $this->assertSame(404, $this->call(self::SUPER, 'POST', ['wazuh', 'hidden_links', '999999', 'restore'], [], ['client_id' => $this->a])[0]);
        // a link from before names were stored cannot be shown to be the same computer: the restore is refused, changes nothing, and a person links by hand
        $this->assertSame(409, $this->call(self::SUPER, 'POST', ['wazuh', 'hidden_links', (string) $dev, 'restore'], [], ['client_id' => $this->a])[0]);
        $this->assertSame([], $this->active($this->a));
        $this->assertNotNull($this->row($f)['suspended_at']);
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'devices', (string) $dev, 'link'], [], ['client_id' => $this->a, 'agent_id' => '001'])[0]);
        $this->assertSame(['001'], $this->active($this->a));
        $this->assertNull($this->row($f)['suspended_at']);
        $ov = $this->overview();
        $this->assertSame([1, 0, 1], [$ov['coverage']['devices_covered'], $ov['findings']['hidden'], $ov['findings']['open_total']]);
        $this->consistent('restored');
    }

    public function testAHiddenLinkOfAClientsOwnConnectionHasTheSameWayBackAndDiscardingIsRemembered(): void
    {
        $this->boots();
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addAgent('002', 'web02', '10.0.0.6')->addVulnerability('001', 'High')->addVulnerability('002', 'High');
        $d1 = $this->device($this->a, 'renamed-1', '10.0.0.5');   // names that no longer match: the sync cannot restore them
        $d2 = $this->device($this->a, 'renamed-2', '10.0.0.6');
        $this->createOwn($this->a);
        $this->h->db->execute('UPDATE security_integration SET updated_at = ? WHERE client_id = ?', ['2021-01-01 00:00:00', $this->a]);
        $f1 = $this->legacyLink('001', 'renamed-1', $d1, 'high');
        $f2 = (function () use ($d2): int {
            $now = gmdate('Y-m-d H:i:s');
            $this->h->db->execute("INSERT INTO security_wazuh_link (client_id, agent_id, device_id, linked_at, connection_key) VALUES (?, '002', ?, ?, '')", [$this->a, $d2, '2020-01-01 00:00:00']);
            $this->h->db->execute("INSERT INTO security_finding (client_id, provider, external_id, device_id, severity, kind, title, ref_url, first_seen, last_seen, status) VALUES (?, 'wazuh', 'agent:002:vulnerability', ?, 'high', 'vulnerability', 't', '', ?, ?, 'open')", [$this->a, $d2, $now, $now]);

            return (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
        })();
        (new Migration0075WazuhConnectionHardening())->up($this->h->db);
        $this->sync();
        $this->assertSame([], $this->active($this->a));
        $this->consistent('own connection, hidden');
        $this->assertSame(2, count($this->call(self::SUPER, 'GET', ['wazuh', 'hidden_links'])[1]['items']), 'the list covers own connections too');
        $this->assertSame(409, $this->call(self::SUPER, 'POST', ['wazuh', 'hidden_links', (string) $d1, 'restore'], [], ['client_id' => $this->a])[0], 'no stored name: refused');
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'devices', (string) $d1, 'link'], [], ['client_id' => $this->a, 'agent_id' => '001'])[0]);
        $this->assertSame(['001'], $this->active($this->a));
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'hidden_links', (string) $d2, 'discard'], [], ['client_id' => $this->a])[0]);
        $this->assertSame('resolved', $this->row($f2)['status'], 'a person decided');
        $this->assertSame(1, $this->rows("SELECT COUNT(*) c FROM security_wazuh_suggestion WHERE state = 'rejected' AND device_id = ?", [$d2]), 'and the decision is remembered');
        $this->consistent('own connection, restored and discarded');
    }

    // ------------------------------------------------------------------ N2: an agent that is gone, the same computer enrolled again

    public function testAnAgentThatVanishedAndEnrolsAgainIsRelinkedAtOnceAndNothingIsResolvedFromItsAbsence(): void
    {
        $this->boots(['wazuh_auto_match_by_name' => true]);
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addVulnerability('001', 'Critical');
        $dev = $this->device($this->a, 'web01', '10.0.0.5');
        $this->createGlobal();
        $this->sync();
        $old = $this->findingOf('001');
        $this->assertSame(['001'], $this->active($this->a));
        // deleted on the manager; the same computer enrols as 002 with a new critical
        $this->wazuh->removeAgent('001')->addAgent('002', 'web01', '10.0.0.5')->addVulnerability('002', 'Critical');
        $this->sync();
        $this->assertSame(['002'], $this->active($this->a), 'relinked at once');
        $this->assertSame('open', $this->row((int) $old['id'])['status'], 'the old agent\'s finding is not resolved because its agent is gone');
        $this->assertSame('open', $this->findingOf('002')['status'], 'the new agent\'s critical is imported');
        $this->consistent('re-enrolled');
        $this->h->db->execute("UPDATE security_wazuh_link SET linked_at = ? WHERE agent_id = '002'", [gmdate('Y-m-d H:i:s', time() - 2 * 86400)]);
        $this->sync();
        $this->assertSame('resolved', $this->row((int) $old['id'])['status'], 'a complete read of the agent that has the computer now does not list it, a day later');
        $this->assertSame('open', $this->findingOf('002')['status']);
        $this->consistent('a day later');
        $this->assertSame($dev, (int) $this->h->db->fetchOne("SELECT device_id FROM security_wazuh_link WHERE agent_id = '002'")['device_id']);
    }

    public function testWhileAnAgentIsMissingNothingIsResolvedItIsShownAsMissingAndNotCoveredAndWithoutAutoMatchTheNewAgentIsSuggestedAtOnce(): void
    {
        $this->boots();
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addVulnerability('001', 'Critical');
        $dev = $this->device($this->a, 'web01', '10.0.0.5');
        $this->createOwn($this->a);   // an own connection links by name by itself, so go through the company-wide one for the suggestion
        $this->h->db->execute('DELETE FROM security_integration');
        $this->h->db->execute('DELETE FROM security_wazuh_link');
        $this->createGlobal();
        $this->h->db->execute("INSERT INTO security_wazuh_link (client_id, agent_id, device_id, linked_at, connection_key, agent_name, agent_registered) VALUES (?, '001', ?, ?, ?, 'web01', '2026-01-01T00:00:00Z')", [$this->a, $dev, gmdate('Y-m-d H:i:s'), \RivetCore\Security\Wazuh\WazuhConnectionIdentity::of((int) $this->h->db->fetchOne("SELECT id FROM security_integration WHERE client_id = 0")['id'], self::SETTINGS['manager_url'])]);
        $this->sync();
        $f = $this->findingOf('001');
        $this->assertSame('open', $f['status']);
        $this->wazuh->removeAgent('001')->addAgent('002', 'web01', '10.0.0.5');
        $this->sync();
        $this->assertSame(['001'], $this->active($this->a), 'automatic matching is off: the link waits');
        $this->assertSame('open', $this->findingOf('001')['status']);
        $ov = $this->overview();
        $this->assertSame([0, 1], [$ov['coverage']['devices_covered'], $ov['coverage']['hidden']['missing_agents']], 'a missing agent is not covered');
        $this->assertNotNull((new \RivetCore\Security\SecurityOverviewService($this->h->module->sql(), null))->deviceSecurity(self::SUPER, $this->a, $dev)['hidden']['agent_missing_since'], 'and says since when');
        $this->consistent('missing');
        [, $j] = $this->call(self::SUPER, 'GET', ['wazuh', 'suggestions']);
        $this->assertSame([['002', $dev]], array_map(static fn (array $i): array => [$i['agent_id'], $i['device_id']], $j['items']), 'suggested at once, already filled in');
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'suggestions', (string) $j['items'][0]['id'], 'confirm'])[0]);
        $this->assertSame(['002'], $this->active($this->a));
        $this->consistent('confirmed');
    }

    // ------------------------------------------------------------------ N3: the same instant, written differently; a manager that was restored

    public function testTheSameInstantWrittenWithAnotherOffsetChangesNothing(): void
    {
        $this->boots();
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5', registeredAt: '2026-01-01T00:00:00Z')->addVulnerability('001', 'High');
        $this->device($this->a, 'web01', '10.0.0.5');
        $this->createOwn($this->a);
        $this->sync();
        $this->assertSame(['001'], $this->active($this->a));
        $this->wazuh->removeAgent('001')->addAgent('001', 'web01', '10.0.0.5', registeredAt: '2026-01-01T00:00:00+00:00')->addVulnerability('001', 'High');
        $this->sync();
        $this->wazuh->removeAgent('001')->addAgent('001', 'web01', '10.0.0.5', registeredAt: '2026-01-01T02:00:00+02:00')->addVulnerability('001', 'High');
        $this->sync();
        $this->assertSame(['001'], $this->active($this->a));
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE suspended_at IS NOT NULL'));
        $this->assertSame('open', $this->findingOf('001')['status']);
        $this->consistent('same instant');
    }

    public function testManyLinksChangingAtOnceHoldTheConnectionUntilAnAdministratorAcceptsIt(): void
    {
        $this->boots();
        $ids = ['001', '002', '003', '004', '005'];
        foreach ($ids as $i => $id) {
            $this->wazuh->addAgent($id, 'srv0' . ($i + 1), '10.0.0.' . (10 + $i))->addVulnerability($id, 'High');
            $this->device($this->a, 'srv0' . ($i + 1), '10.0.0.' . (10 + $i));
        }
        $this->createOwn($this->a);
        $this->sync();
        $this->assertSame($ids, $this->active($this->a));
        // the manager is rebuilt from scratch: every agent registers again, the findings are fixed in the meantime
        foreach ($ids as $i => $id) {
            $this->wazuh->removeAgent($id)->addAgent($id, 'srv0' . ($i + 1), '10.0.0.' . (10 + $i), registeredAt: '2026-12-20T00:00:00Z');
        }
        $out = $this->sync();
        $this->assertSame($ids, $this->active($this->a), 'nothing is changed');
        $this->assertSame(0, $out['resolved']);
        $this->assertSame(5, $this->rows("SELECT COUNT(*) c FROM security_finding WHERE status = 'open' AND suspended_at IS NULL"), 'nothing is hidden or resolved');
        $state = $this->h->module->wazuhManagement()->syncState(self::SUPER, $this->a);
        $this->assertSame(['rebuilt', 5], [$state['hold']['reason'], $state['hold']['count']]);
        $this->assertStringContainsString('restored or rebuilt', (string) $state['last_error']);
        $this->consistent('held');
        $this->sync();
        $this->assertSame($ids, $this->active($this->a), 'held until a person accepts');
        $this->assertSame(403, $this->call(self::TECH, 'POST', ['wazuh', 'accept_rebuild'], [], ['client_id' => $this->a])[0]);
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'accept_rebuild'], [], ['client_id' => $this->a])[0]);
        $this->assertNull($this->h->module->wazuhManagement()->syncState(self::SUPER, $this->a)['hold']);
        $this->assertSame('2026-12-20T00:00:00Z', (string) $this->h->db->fetchOne("SELECT agent_registered FROM security_wazuh_link WHERE agent_id = '003'")['agent_registered']);
        $this->wazuh->clearFindings('002');
        $this->sync();
        $this->assertSame($ids, $this->active($this->a));
        $this->assertSame('resolved', $this->findingOf('002')['status'], 'after it was accepted the sync resolves again, by the rules');
        $this->consistent('accepted');
    }

    public function testAHoldEndsByItselfWhenTheManagerIsBackToWhatTheLinksSay(): void
    {
        $this->boots();
        $ids = ['001', '002', '003'];
        foreach ($ids as $i => $id) {
            $this->wazuh->addAgent($id, 'srv0' . ($i + 1), '10.0.0.' . (10 + $i));
            $this->device($this->a, 'srv0' . ($i + 1), '10.0.0.' . (10 + $i));
        }
        $this->createOwn($this->a);
        $this->sync();
        foreach ($ids as $i => $id) {
            $this->wazuh->removeAgent($id)->addAgent($id, 'srv0' . ($i + 1), '10.0.0.' . (10 + $i), registeredAt: '2026-12-20T00:00:00Z');
        }
        $this->sync();
        $this->assertNotNull($this->h->module->wazuhManagement()->syncState(self::SUPER, $this->a)['hold']);
        foreach ($ids as $i => $id) {
            $this->wazuh->removeAgent($id)->addAgent($id, 'srv0' . ($i + 1), '10.0.0.' . (10 + $i));   // the backup was restored
        }
        $this->sync();
        $this->assertNull($this->h->module->wazuhManagement()->syncState(self::SUPER, $this->a)['hold']);
        $this->assertSame($ids, $this->active($this->a));
    }

    // ------------------------------------------------------------------ N4: pause only the kind that cannot be read

    public function testOnlyTheKindThatCannotBeReadPausesAndTheReasonIsShown(): void
    {
        $this->boots();
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addVulnerability('001', 'High')->addFimFile('001');
        $this->device($this->a, 'web01', '10.0.0.5');
        $this->createOwn($this->a);
        $this->sync();
        $this->assertSame(['open', 'open'], [$this->findingOf('001')['status'], $this->findingOf('001', 'fim')['status']]);
        $this->wazuh->clearFindings();   // both are fixed on the endpoint
        $this->tamper = static fn (string $u, WazuhResponse $r): WazuhResponse => str_contains($u, 'wazuh-states-fim-files') ? new WazuhResponse(404, '{"error":"no such index"}') : $r;
        $this->sync();
        $this->assertSame('resolved', $this->findingOf('001')['status'], 'the kind that could be read resolves');
        $this->assertSame('open', $this->findingOf('001', 'fim')['status'], 'the kind that could not be read does not');
        $kinds = $this->h->module->wazuhManagement()->syncState(self::SUPER, $this->a)['kinds'];
        $this->assertSame(['ok', 'ok', 'index_missing'], [$kinds['vulnerability'], $kinds['sca'], $kinds['fim']]);
        $this->tamper = null;
        $this->sync();
        $this->assertSame('resolved', $this->findingOf('001', 'fim')['status'], 'and it resolves once the kind is readable');
    }

    public function testADegradedManagerPausesResolvingAndSaysSoPerKind(): void
    {
        $this->boots();
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addVulnerability('001', 'High');
        $this->device($this->a, 'web01', '10.0.0.5');
        $this->createOwn($this->a);
        $this->sync();
        $this->wazuh->clearFindings();
        $this->wazuh->apiVersion = 'v5.0.1';
        $this->h->clock->advance(300);
        $this->sync();
        $this->assertSame('open', $this->findingOf('001')['status']);
        $this->assertSame(['manager_degraded', 'manager_degraded', 'manager_degraded'], array_values($this->h->module->wazuhManagement()->syncState(self::SUPER, $this->a)['kinds']));
    }

    // ------------------------------------------------------------------ N5 and L1: what a person decided is not undone

    public function testTheCompanyWideSyncKeepsEveryRejectionAndUnlinkingAHiddenLinkIsRemembered(): void
    {
        $this->boots(['wazuh_auto_match_by_name' => true]);
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5');
        $dev = $this->device($this->a, 'web01', '10.0.0.5');
        $this->createGlobal();
        $this->h->db->execute("INSERT INTO security_wazuh_suggestion (connection_key, agent_id, agent_name, client_id, device_id, state, created_at) VALUES ('another-connection', '009', 'x', ?, 999, 'rejected', ?), ('another-connection', '008', 'y', ?, 998, 'pending', ?)", [$this->a, gmdate('Y-m-d H:i:s'), $this->a, gmdate('Y-m-d H:i:s')]);
        $this->legacyLink('001', 'web01', $dev, 'high');
        (new Migration0075WazuhConnectionHardening())->up($this->h->db);
        $this->assertSame(200, $this->call(self::TECH, 'POST', ['wazuh', 'devices', (string) $dev, 'unlink'], [], ['client_id' => $this->a])[0], 'unlinking a hidden link');
        $this->assertSame(1, $this->rows("SELECT COUNT(*) c FROM security_wazuh_suggestion WHERE state = 'rejected' AND agent_id = '001' AND device_id = ? AND connection_key <> ''", [$dev]), 'is remembered');
        $this->sync();
        $this->sync();
        $this->assertSame([], $this->active($this->a), 'and not undone by the automatic match');
        $this->assertSame(1, $this->rows("SELECT COUNT(*) c FROM security_wazuh_suggestion WHERE connection_key = 'another-connection' AND state = 'rejected'"), 'the sync of this connection never deletes another connection\'s rejection');
    }

    // ------------------------------------------------------------------ L4 and L5

    public function testASaveThatWasReadBeforeSomeoneElsesSaveIsRefusedAndNothingIsMixed(): void
    {
        $this->boots();
        $this->createOwn($this->a);
        $store = $this->rawStore();
        $seen = $store->get(null, $this->a, 'wazuh');
        $this->assertNotNull($seen?->version);
        $store->save(null, $this->a, 'wazuh', ['manager_url' => 'https://other.example.test:55000'] + self::SETTINGS, ['api_password' => 'new-pass', 'indexer_password' => 'new-idx'], null, $seen->version);
        try {
            $store->save(null, $this->a, 'wazuh', ['manager_url' => 'https://third.example.test:55000'] + self::SETTINGS, ['api_password' => 'third-pass', 'indexer_password' => 'third-idx'], null, $seen->version);
            $this->fail('the second save was read before the first');
        } catch (SecurityIntegrationException $e) {
            $this->assertSame(SecurityIntegrationException::CONFLICT, $e->reason);
        }
        $now = $store->get(null, $this->a, 'wazuh');
        $this->assertSame('https://other.example.test:55000', $now?->settings['manager_url'], 'the first save stands whole');
        $this->assertSame(['api_password' => 'new-pass', 'indexer_password' => 'new-idx'], $store->withSecrets(null, $this->a, 'wazuh', static fn (array $s): array => $s));
        // through the REST route the current version is read first: an ordinary save works, and the version moves on
        $v = $now->version;
        $this->assertSame(200, $this->call(self::SUPER, 'PUT', ['security_integrations', 'wazuh'], [], ['client_id' => $this->a, 'settings' => ['api_user' => 'again'] + $now->settings])[0]);
        $this->assertSame($v + 1, $store->get(null, $this->a, 'wazuh')?->version);
    }

    public function testALockPerClientSoOneClientsSyncDoesNotBlockAnotherAndASkippedClientIsReportedAsSkipped(): void
    {
        $this->boots(['wazuh_auto_match_by_name' => true]);
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addAgent('002', 'db01', '10.1.0.5')->addVulnerability('001', 'High')->addVulnerability('002', 'High');
        $this->device($this->a, 'web01', '10.0.0.5');
        $this->device($this->b, 'db01', '10.1.0.5');
        $this->createGlobal();
        $other = \RivetCore\Tests\Support\ScratchDb::connect();
        $this->assertNotNull($other);
        $db = (string) getenv('RIVETCORE_TEST_DB_NAME');
        $lock = static fn (string $part): string => 'rivetcore_wazuh_sync:' . $db . ':' . $part;
        $this->assertSame(1, (int) $other->query("SELECT GET_LOCK('" . $lock('0:' . $this->a) . "', 0) AS l")->fetch_assoc()['l']);
        try {
            $sync = $this->h->module->wazuhSync(true);
            $this->assertIsArray($sync->syncConnection(self::TECH, $this->b), 'client b is not blocked by client a\'s run');
            $out = $sync->run();
            $this->assertSame([1, 0], [$out['skipped'], $out['failed']], 'client a was left to its own run: skipped, not failed');
            $this->assertSame(0, $this->rows("SELECT COUNT(*) c FROM security_finding WHERE client_id = ?", [$this->a]), 'and nothing of it was imported');
            $this->assertSame(1, $this->rows("SELECT COUNT(*) c FROM security_finding WHERE client_id = ?", [$this->b]));
        } finally {
            $other->query("SELECT RELEASE_LOCK('" . $lock('0:' . $this->a) . "')");
            $other->close();
        }
    }

    // ------------------------------------------------------------------ the month

    public function testAMonthOfOrdinaryLifeNeverHidesOrLosesAnything(): void
    {
        $this->boots(['wazuh_auto_match_by_name' => true]);
        $hosts = ['web01' => '001', 'web02' => '002', 'db01' => '003', 'app01' => '004'];
        $devs = [];
        foreach (array_keys($hosts) as $i => $host) {
            $devs[$host] = $this->device($this->a, $host, '10.0.0.' . (20 + $i));
        }
        foreach ($hosts as $host => $id) {
            $this->wazuh->addAgent($id, $host, '10.0.0.' . (20 + array_search($host, array_keys($hosts), true)), registeredAt: '2026-01-01T00:00:00Z');
        }
        $this->wazuh->addVulnerability('001', 'Critical')->addVulnerability('002', 'High')->addScaCheck('003', 'failed')->addFimFile('004');
        $this->createGlobal();

        $this->sync();
        $this->consistent('day 1');
        $this->assertSame(['001', '002', '003', '004'], $this->active($this->a));

        for ($day = 2; $day <= 4; ++$day) {   // ordinary days
            $this->h->clock->advance(86400);
            $this->sync();
            $this->consistent("day $day");
        }

        // day 5: web02 is reinstalled and enrols again under a new id (a new critical with it)
        $this->wazuh->removeAgent('002')->addAgent('005', 'web02', '10.0.0.21', registeredAt: '2026-12-05T00:00:00Z')->addVulnerability('005', 'Critical');
        $this->sync();
        $this->consistent('day 5');
        $this->assertSame(['001', '003', '004', '005'], $this->active($this->a));
        $this->assertSame('open', $this->findingOf('002')['status'], 'the finding of the vanished agent is kept');
        $this->assertSame('open', $this->findingOf('005')['status'], 'the new critical is shown');

        // day 7: the fim index goes missing
        $this->h->clock->advance(2 * 86400);
        $this->wazuh->clearFindings('004');
        $this->tamper = static fn (string $u, WazuhResponse $r): WazuhResponse => str_contains($u, 'wazuh-states-fim-files') ? new WazuhResponse(404, '{"error":"no such index"}') : $r;
        $this->sync();
        $this->consistent('day 7');
        $this->assertSame('open', $this->findingOf('004', 'fim')['status'], 'not resolved while its kind cannot be read');
        $this->tamper = null;

        // day 9: a manager newer than the tested one (degraded): nothing resolves, nothing is lost
        $this->h->clock->advance(2 * 86400);
        $this->wazuh->apiVersion = 'v5.0.1';
        $this->wazuh->clearFindings('003');
        $this->sync();
        $this->consistent('day 9');
        $this->assertSame('open', $this->findingOf('003', 'sca')['status']);
        $this->wazuh->apiVersion = 'v5.0.0';
        $this->h->clock->advance(300);

        // day 10: healthy again: what is fixed resolves, and the replaced agent's finding resolves too (its successor is a day old by now)
        $this->h->clock->advance(86400);
        $this->h->db->execute("UPDATE security_wazuh_link SET linked_at = ? WHERE agent_id = '005'", [gmdate('Y-m-d H:i:s', time() - 3 * 86400)]);
        $this->sync();
        $this->consistent('day 10');
        $this->assertSame(['resolved', 'resolved', 'resolved'], [$this->findingOf('004', 'fim')['status'], $this->findingOf('003', 'sca')['status'], $this->findingOf('002')['status']]);

        // day 14: the manager is restored from a backup and writes the registration dates with another offset: nothing changes
        foreach ($hosts as $host => $id) {
            if ($id === '002') {
                continue;
            }
            $idx = array_search($host, array_keys($hosts), true);
            $reg = $id === '005' ? '2026-12-05T00:00:00+00:00' : '2026-01-01T00:00:00+00:00';
            $this->wazuh->removeAgent($id)->addAgent($id, $host, '10.0.0.' . (20 + $idx), registeredAt: $reg);
        }
        $this->wazuh->removeAgent('005')->addAgent('005', 'web02', '10.0.0.21', registeredAt: '2026-12-05T00:00:00+00:00')->addVulnerability('001', 'Critical')->addVulnerability('005', 'Critical');
        $this->sync();
        $this->consistent('day 14');
        $this->assertSame(['001', '003', '004', '005'], $this->active($this->a));

        // day 18: a computer is renamed (its agent keeps its registration)
        $this->h->db->execute('UPDATE endpoint_agent_devices SET hostname = ? WHERE device_id = ?', ['db01-new', $devs['db01']]);
        $this->wazuh->removeAgent('003')->addAgent('003', 'db01-new', '10.0.0.22', registeredAt: '2026-01-01T00:00:00+00:00');
        $this->sync();
        $this->consistent('day 18');
        $this->assertSame(['001', '003', '004', '005'], $this->active($this->a), 'a renamed computer keeps its agent');
        $this->assertSame('db01-new', (string) $this->h->db->fetchOne("SELECT agent_name FROM security_wazuh_link WHERE agent_id = '003'")['agent_name']);

        // day 20: an administrator unlinks web01 by mistake; the next syncs do not undo it; day 21: the administrator undoes it
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'devices', (string) $devs['web01'], 'unlink'], [], ['client_id' => $this->a])[0]);
        $this->consistent('day 20, unlinked');
        $this->sync();
        $this->sync();
        $this->consistent('day 20, synced');
        $this->assertSame(['003', '004', '005'], $this->active($this->a));
        [, $j] = $this->call(self::SUPER, 'GET', ['wazuh', 'suggestions'], ['state' => 'rejected']);
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'suggestions', (string) $j['items'][0]['id'], 'confirm'])[0]);
        $this->consistent('day 21, undone');
        $this->assertSame(['001', '003', '004', '005'], $this->active($this->a));
        $this->sync();
        $this->consistent('day 22');
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE suspended_at IS NOT NULL'), 'nothing was ever hidden in a month of ordinary life');
    }

    // ------------------------------------------------------------------ accepting a rebuild takes over a computer only by name

    private function globalKey(): string
    {
        return \RivetCore\Security\Wazuh\WazuhConnectionIdentity::of((int) $this->h->db->fetchOne('SELECT id FROM security_integration WHERE client_id = 0')['id'], self::SETTINGS['manager_url']);
    }

    private function manualLink(int $client, string $agent, int $device, string $name, string $registered = '2026-01-01T00:00:00Z'): void
    {
        $this->h->db->execute('INSERT INTO security_wazuh_link (client_id, agent_id, device_id, linked_at, connection_key, agent_name, agent_registered) VALUES (?, ?, ?, ?, ?, ?, ?)', [$client, $agent, $device, gmdate('Y-m-d H:i:s'), $this->globalKey(), $name, $registered]);
    }

    private function accept(): array
    {
        [$s, $j] = $this->call(self::SUPER, 'POST', ['wazuh', 'accept_rebuild'], [], ['client_id' => 0]);
        $this->assertSame(200, $s);

        return $j;
    }

    /** @return list<string> */
    private function linkedNames(int $client): array
    {
        return array_map('strval', array_column($this->h->db->fetchAll('SELECT l.agent_name FROM security_wazuh_link l WHERE l.client_id = ? AND l.suspended_at IS NULL ORDER BY l.agent_name', [$client]), 'agent_name'));
    }

    public function testIdsHandedOutAgainAcrossTwoClientsAreNotTakenOverByAccepting(): void
    {
        $this->boots(['wazuh_auto_match_by_name' => true]);
        $this->createGlobal();
        $names = ['a1', 'a2', 'a3', 'b1', 'b2', 'b3'];
        foreach ($names as $i => $n) {
            $this->wazuh->addAgent(sprintf('%03d', $i + 1), $n, '10.0.0.' . (10 + $i))->addVulnerability(sprintf('%03d', $i + 1), 'Critical');
            $this->device($i < 3 ? $this->a : $this->b, $n, '10.0.0.' . (10 + $i));
        }
        $this->sync();
        $this->assertSame(['a1', 'a2', 'a3'], $this->linkedNames($this->a));
        // rebuilt: the computers of client b enrol first and get ids 001 to 003, client a's follow
        foreach ($names as $i => $n) {
            $this->wazuh->removeAgent(sprintf('%03d', $i + 1));
        }
        foreach (['b1', 'b2', 'b3', 'a1', 'a2', 'a3'] as $i => $n) {
            $this->wazuh->addAgent(sprintf('%03d', $i + 1), $n, '10.0.0.' . (10 + $i), registeredAt: '2026-12-20T00:00:00Z');
        }
        $this->sync();
        $this->assertNotNull($this->h->module->wazuhManagement()->hold(0));
        $r = $this->accept();
        $this->assertSame([0, 6], [$r['adopted'], $r['waiting']], 'no id is taken over: the names differ');
        $this->assertSame([], $this->linkedNames($this->a));
        $this->assertSame([], $this->linkedNames($this->b));
        $this->assertSame(0, $this->rows("SELECT COUNT(*) c FROM security_wazuh_link WHERE client_id = ? AND suspended_at IS NULL", [$this->a]), 'client a sees nothing of client b');
        $this->assertSame(6, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE suspended_at IS NOT NULL'), 'all six wait for a person');
        $this->assertNull($this->h->module->wazuhManagement()->hold(0));
        $this->sync();
        $this->assertSame(6, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE suspended_at IS NOT NULL'), 'a later sync does not guess either');
        $this->assertSame(0, $this->rows("SELECT COUNT(*) c FROM security_wazuh_link WHERE suspended_at IS NULL"));
    }

    public function testANewDateForTheWholeFleetWithTheSameNamesIsAcceptedInOneClick(): void
    {
        $this->boots(['wazuh_auto_match_by_name' => true]);
        $this->createGlobal();
        foreach (['a1', 'a2', 'b1', 'b2'] as $i => $n) {
            $this->wazuh->addAgent(sprintf('%03d', $i + 1), $n, '10.0.0.' . (10 + $i))->addVulnerability(sprintf('%03d', $i + 1), 'High');
            $this->device($i < 2 ? $this->a : $this->b, $n, '10.0.0.' . (10 + $i));
        }
        $this->sync();
        foreach (['a1', 'a2', 'b1', 'b2'] as $i => $n) {
            $this->wazuh->removeAgent(sprintf('%03d', $i + 1))->addAgent(sprintf('%03d', $i + 1), strtoupper($n) . '.', '10.0.0.' . (10 + $i), registeredAt: '2026-12-20T00:00:00Z');
        }
        $this->sync();
        $this->assertNotNull($this->h->module->wazuhManagement()->hold(0));
        // a run for one client of the company-wide connection neither clears nor measures the hold
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'sync_now'], [], ['client_id' => $this->a])[0]);
        $this->assertNotNull($this->h->module->wazuhManagement()->hold(0), 'still held after one client synced');
        $r = $this->accept();
        $this->assertSame(['adopted' => 4, 'waiting' => 0], ['adopted' => $r['adopted'], 'waiting' => $r['waiting']]);
        $this->assertSame(2, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE client_id = ? AND suspended_at IS NULL', [$this->a]));
        $this->assertSame(2, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE client_id = ? AND suspended_at IS NULL', [$this->b]));
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE suspended_at IS NOT NULL'));
        $this->consistent('accepted in one click');
    }

    public function testTwoComputersWithTheSameNameInDifferentClientsAreNeverTakenOverByName(): void
    {
        $this->boots();
        $this->createGlobal();
        $devs = [
            ['001', 'srv1', $this->a], ['002', 'srv2', $this->a], ['003', 'dup', $this->a], ['004', 'dup', $this->b],
        ];
        foreach ($devs as [$id, $n, $c]) {
            $this->wazuh->addAgent($id, $n, '10.0.1.' . (int) $id, registeredAt: '2026-12-20T00:00:00Z');
            $this->manualLink($c, $id, $this->device($c, $n, '10.0.1.' . (int) $id), $n);
        }
        $this->sync();
        $this->assertNotNull($this->h->module->wazuhManagement()->hold(0));
        $r = $this->accept();
        $this->assertSame([2, 2], [$r['adopted'], $r['waiting']], 'srv1 and srv2 are taken over, both dup links wait');
        $this->assertSame(['srv1', 'srv2'], array_merge($this->linkedNames($this->a), []));
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE client_id = ? AND suspended_at IS NULL', [$this->b]));
    }

    public function testALinkWithoutAStoredNameIsHiddenNotGuessed(): void
    {
        $this->boots();
        $this->createGlobal();
        foreach (['001', '002', '003'] as $i => $id) {
            $this->wazuh->addAgent($id, 'old' . $i, '10.0.2.' . $i, registeredAt: '2026-12-20T00:00:00Z');
            $this->manualLink($this->a, $id, $this->device($this->a, 'old' . $i, '10.0.2.' . $i), '');
        }
        $this->sync();
        $this->assertNotNull($this->h->module->wazuhManagement()->hold(0));
        $r = $this->accept();
        $this->assertSame([0, 3], [$r['adopted'], $r['waiting']]);
        $this->assertSame([], $this->active($this->a));
        $this->assertSame(3, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE client_id = ? AND suspended_at IS NOT NULL', [$this->a]));
    }

    public function testAnAgentNameThatTheManagerListsTwiceIsNeverTakenOver(): void
    {
        $this->boots();
        $this->createGlobal();
        foreach ([['001', 'dc01', $this->a], ['002', 'srv2', $this->a], ['003', 'srv3', $this->a]] as [$id, $n, $c]) {
            $this->wazuh->addAgent($id, $n, '10.0.3.' . (int) $id, registeredAt: '2026-12-20T00:00:00Z');
            $this->manualLink($c, $id, $this->device($c, $n, '10.0.3.' . (int) $id), $n);
        }
        $this->wazuh->addAgent('009', 'dc01', '10.7.7.9', registeredAt: '2026-12-20T00:00:00Z');   // client b's computer: it exists only in Wazuh
        $this->sync();
        $this->assertNotNull($this->h->module->wazuhManagement()->hold(0));
        $r = $this->accept();
        $this->assertSame([2, 1], [$r['adopted'], $r['waiting']], 'dc01 waits: the manager lists two of that name');
        $this->assertSame(['srv2', 'srv3'], $this->linkedNames($this->a));
    }

    /** @return array{0:int,1:int} adopted, waiting */
    private function lateEnrolment(bool $autoMatch, string $deviceIp): array
    {
        $this->boots($autoMatch ? ['wazuh_auto_match_by_name' => true] : []);
        $this->createGlobal();
        foreach ([['001', 'dc01', $deviceIp], ['002', 'srv2', '10.0.4.2'], ['003', 'srv3', '10.0.4.3']] as [$id, $n, $ip]) {
            $this->manualLink($this->a, $id, $this->device($this->a, $n, $ip), $n);
        }
        // rebuilt: a's dc01 has not enrolled again; client b's computer of the same name took id 001, from another address
        $this->wazuh->addAgent('001', 'dc01', '10.7.7.7', registeredAt: '2026-12-20T00:00:00Z');
        $this->wazuh->addAgent('002', 'srv2', '10.0.4.2', registeredAt: '2026-12-20T00:00:00Z');
        $this->wazuh->addAgent('003', 'srv3', '10.0.4.3', registeredAt: '2026-12-20T00:00:00Z');
        $this->sync();
        $this->assertNotNull($this->h->module->wazuhManagement()->hold(0));
        $r = $this->accept();

        return [$r['adopted'], $r['waiting']];
    }

    public function testALateEnrolmentIsNotTakenOverWhenNamesAreNotTheRuleAndTheAddressDiffers(): void
    {
        $this->assertSame([2, 1], $this->lateEnrolment(false, '10.0.4.1'));
        $this->assertSame(['srv2', 'srv3'], $this->linkedNames($this->a));
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE client_id = ? AND suspended_at IS NOT NULL', [$this->a]), 'hidden, and restorable by a person');
    }

    public function testALateEnrolmentOfAComputerWithoutAKnownAddressIsTakenOverByName(): void
    {
        $this->assertSame([3, 0], $this->lateEnrolment(false, ''), 'known limit: with no address to compare the name decides');
    }

    public function testWhereNamesAreTheRuleNoAddressIsChecked(): void
    {
        $this->assertSame([3, 0], $this->lateEnrolment(true, '10.0.4.1'), 'known limit: with auto-match by name on, the name decides');
    }

    // ------------------------------------------------------------------ a stored name is the proof, not the agent id

    private function hiddenIdentityLink(int $client, string $agent, int $device, string $name): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->h->db->execute('INSERT INTO security_wazuh_link (client_id, agent_id, device_id, linked_at, connection_key, agent_name, agent_registered, suspended_at, suspended_reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)', [$client, $agent, $device, $now, $this->globalKey(), $name, '2026-01-01T00:00:00Z', $now, 'identity']);
    }

    private function suggestionRow(string $agent, string $name, int $client, int $device): int
    {
        $this->h->db->execute("INSERT INTO security_wazuh_suggestion (connection_key, agent_id, agent_name, client_id, device_id, state, created_at) VALUES (?, ?, ?, ?, ?, 'pending', ?)", [$this->globalKey(), $agent, $name, $client, $device, gmdate('Y-m-d H:i:s')]);

        return (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
    }

    public function testRestoringAHiddenLinkAfterARebuildIsRefusedWhenTheIdIsAnotherClientsComputer(): void
    {
        $this->boots();
        $this->createGlobal();
        $dev = [];
        foreach (['a1', 'a2', 'a3', 'b1', 'b2', 'b3'] as $i => $n) {
            $c = $i < 3 ? $this->a : $this->b;
            $dev[$n] = $this->device($c, $n, '10.0.5.' . ($i + 1));
            $this->manualLink($c, sprintf('%03d', $i + 1), $dev[$n], $n);
        }
        foreach (['b1', 'b2', 'b3', 'a1', 'a2', 'a3'] as $i => $n) {   // rebuilt: client b's computers took ids 001 to 003
            $this->wazuh->addAgent(sprintf('%03d', $i + 1), $n, '10.9.5.' . ($i + 1), registeredAt: '2026-12-20T00:00:00Z');
        }
        $this->sync();
        $this->assertSame([0, 6], array_values(array_intersect_key($this->accept(), ['adopted' => 0, 'waiting' => 0])));
        $before = $this->h->db->fetchAll('SELECT client_id, agent_id, device_id, suspended_at, agent_name FROM security_wazuh_link ORDER BY client_id, agent_id');
        [$s, $j] = $this->call(self::SUPER, 'POST', ['wazuh', 'hidden_links', (string) $dev['a1'], 'restore'], [], ['client_id' => $this->a]);
        $this->assertSame(409, $s);
        $this->assertStringContainsString('link the computer to the agent by hand', (string) ($j['error'] ?? ''), 'the refusal says what to do');
        $this->assertStringNotContainsString('b1', (string) json_encode($j), 'and names nothing of the other client');
        $this->assertSame($before, $this->h->db->fetchAll('SELECT client_id, agent_id, device_id, suspended_at, agent_name FROM security_wazuh_link ORDER BY client_id, agent_id'), 'a refusal changes nothing');
        // the list shows what is on the manager now, to the administrator
        $items = $this->call(self::SUPER, 'GET', ['wazuh', 'hidden_links'])[1]['items'];
        $a1 = array_values(array_filter($items, fn (array $i): bool => $i['device_id'] === $dev['a1']))[0];
        $this->assertSame(['different', 'b1', '10.9.5.1'], [$a1['current_agent_state'], $a1['current_agent_name'], $a1['current_agent_ip']]);
        // a person picks the agent by hand: a1's own new agent is 004
        $this->assertSame(409, $this->call(self::SUPER, 'POST', ['wazuh', 'devices', (string) $dev['a1'], 'link'], [], ['client_id' => $this->a, 'agent_id' => '999'])[0], 'an agent that is not on the manager');
        $this->assertSame(409, $this->call(self::SUPER, 'POST', ['wazuh', 'devices', (string) $dev['a1'], 'link'], [], ['client_id' => $this->a, 'agent_id' => '005'])[0], 'an agent that is linked to another computer');
        $this->assertSame(409, $this->call(self::SUPER, 'POST', ['wazuh', 'devices', (string) $dev['a1'], 'link'], [], ['client_id' => $this->a, 'agent_id' => '004'])[0], 'still held by client b\'s hidden link');
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'hidden_links', (string) $dev['b1'], 'discard'], [], ['client_id' => $this->b])[0]);
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'devices', (string) $dev['a1'], 'link'], [], ['client_id' => $this->a, 'agent_id' => '004'])[0]);
        $this->assertSame(['004'], $this->active($this->a));
        // a limited person sees none of this
        foreach ([self::TECH, self::MANAGER, self::VIEWER, self::SCOPED] as $user) {
            $this->assertSame(403, $this->call($user, 'GET', ['wazuh', 'hidden_links'])[0]);
            $this->assertSame(403, $this->call($user, 'POST', ['wazuh', 'hidden_links', (string) $dev['a2'], 'restore'], [], ['client_id' => $this->a])[0]);
            $this->assertSame(403, $this->call($user, 'POST', ['wazuh', 'devices', (string) $dev['a2'], 'link'], [], ['client_id' => $this->a, 'agent_id' => '005'])[0]);
        }
    }

    private function twoDc01(bool $auto): void
    {
        $this->boots($auto ? ['wazuh_auto_match_by_name' => true] : []);
        $this->createGlobal();
        $a = $this->device($this->a, 'dc01', '10.0.0.1');
        $this->device($this->b, 'dc01', '10.7.7.7');
        $this->hiddenIdentityLink($this->a, '001', $a, 'dc01');
        $this->wazuh->addAgent('001', 'dc01', '10.7.7.7', registeredAt: '2026-12-20T00:00:00Z');   // only client b's dc01 enrolled again
        [$s] = $this->call(self::SUPER, 'POST', ['wazuh', 'hidden_links', (string) $a, 'restore'], [], ['client_id' => $this->a]);
        $this->assertSame(409, $s);
        $this->assertSame([], $this->active($this->a));
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE client_id = ? AND suspended_at IS NOT NULL', [$this->a]));
    }

    public function testTwoComputersCalledDc01WhereNamesAreTheRule(): void
    {
        $this->twoDc01(true);
    }

    public function testTwoComputersCalledDc01WhereAddressesAreChecked(): void
    {
        $this->twoDc01(false);
    }

    public function testASuggestionMadeBeforeARebuildIsNotConfirmedForAnotherComputerAndIsDropped(): void
    {
        $this->boots();
        $this->createGlobal();
        $dev = $this->device($this->a, 'web01', '10.0.6.1');
        $other = $this->device($this->a, 'web02', '10.0.6.2');
        $this->wazuh->addAgent('001', 'web01', '10.0.6.1')->addAgent('002', 'web02', '10.0.6.2');
        $this->sync();
        $this->assertCount(2, $this->call(self::SUPER, 'GET', ['wazuh', 'suggestions'])[1]['items']);
        // rebuilt: id 001 is another computer now, and the name web02 is listed twice
        $this->wazuh->removeAgent('001')->addAgent('001', 'srv-b', '10.9.6.1', registeredAt: '2026-12-20T00:00:00Z');
        $this->wazuh->addAgent('007', 'web02', '10.9.6.7', registeredAt: '2026-12-20T00:00:00Z');
        $items = $this->call(self::SUPER, 'GET', ['wazuh', 'suggestions'])[1]['items'];
        $one = array_values(array_filter($items, static fn (array $i): bool => $i['agent_id'] === '001'))[0];
        $this->assertSame(['different', 'srv-b'], [$one['current_agent_state'], $one['current_agent_name']], 'the list shows what is there now');
        $two = array_values(array_filter($items, static fn (array $i): bool => $i['agent_id'] === '002'))[0];
        foreach ([$one, $two] as $i) {
            $this->assertSame(409, $this->call(self::SUPER, 'POST', ['wazuh', 'suggestions', (string) $i['id'], 'confirm'])[0]);
        }
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link'));
        $this->sync();
        $left = array_column($this->call(self::SUPER, 'GET', ['wazuh', 'suggestions'])[1]['items'], 'agent_id');
        $this->assertNotContains('001', $left, 'the old suggestion is dropped');
        $this->assertNotContains('002', $left);
        foreach ([self::TECH, self::MANAGER, self::VIEWER, self::SCOPED] as $user) {
            $this->assertSame(403, $this->call($user, 'GET', ['wazuh', 'suggestions'])[0]);
            $this->assertSame(403, $this->call($user, 'POST', ['wazuh', 'suggestions', (string) $one['id'], 'confirm'])[0]);
        }
    }

    public function testASuggestionWithoutAStoredNameIsComparedWithTheHostName(): void
    {
        $this->boots();
        $this->createGlobal();
        $good = $this->device($this->a, 'web01', '10.0.7.1');
        $bad = $this->device($this->a, 'web02', '10.0.7.2');
        $this->wazuh->addAgent('001', 'web01', '10.0.7.1')->addAgent('002', 'someone-else', '10.0.7.2');
        $s1 = $this->suggestionRow('001', '', $this->a, $good);
        $s2 = $this->suggestionRow('002', '', $this->a, $bad);
        $this->assertSame(409, $this->call(self::SUPER, 'POST', ['wazuh', 'suggestions', (string) $s2, 'confirm'])[0], 'the agent is not called like the computer: refused, and a person links by hand');
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link'));
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'suggestions', (string) $s1, 'confirm'])[0]);
        $this->assertSame(['001'], $this->active($this->a));
    }

    public function testAnAddressThatDoesNotFitRefusesAConfirmAndAManualLinkIsTheWayOut(): void
    {
        $this->boots();
        $this->createGlobal();
        $dev = $this->device($this->a, 'dc01', '10.0.0.5');
        $this->wazuh->addAgent('001', 'dc01', '203.0.113.9');
        $this->sync();
        $id = (int) $this->call(self::SUPER, 'GET', ['wazuh', 'suggestions'])[1]['items'][0]['id'];
        $this->assertSame(409, $this->call(self::SUPER, 'POST', ['wazuh', 'suggestions', (string) $id, 'confirm'])[0]);
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'devices', (string) $dev, 'link'], [], ['client_id' => $this->a, 'agent_id' => '001'])[0]);
        $this->assertSame(['001'], $this->active($this->a));
    }
}
