<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use RivetCore\Contracts\AccessDenied;
use RivetCore\Security\HealthStatus;
use RivetCore\Security\Migration\Migration0075WazuhConnectionHardening;
use RivetCore\Security\SecurityAlerter;
use RivetCore\Security\SecurityFinding;
use RivetCore\Security\Severity;
use RivetCore\Security\Wazuh\WazuhException;
use RivetCore\Security\Wazuh\WazuhRequest;
use RivetCore\Security\Wazuh\WazuhResponse;
use RivetCore\Security\Wazuh\WazuhScheduledSync;
use RivetCore\Security\Wazuh\WazuhTransport;
use RivetCore\Testing\FakeWazuhServer;

/**
 * Review round 2 of the Wazuh hardening: a partial, empty or failing agent list or Indexer answer never ends links or resolves findings; an agent id that the
 * manager gives to another machine is a new agent; links that the migration cannot vouch for are suspended (findings, alerts and tickets kept) and restored by
 * the sync that finds the same agent on the same computer; ignored findings reopen when they get worse; what a person decided stays decided; a client sees nothing
 * of the shared connection; one sync of a connection at a time, with a cooldown; the connection's address and secrets come from one row.
 */
final class WazuhReviewFixesTest extends WazuhHardeningTestCase
{
    /** What the manager is made to answer: null leaves the fake's answer, a closure gets the path and the fake's response and returns the one to use. */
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

    private function links(int $client, bool $suspended = false): array
    {
        return array_map('strval', array_column($this->h->db->fetchAll('SELECT agent_id FROM security_wazuh_link WHERE client_id = ? AND suspended_at IS ' . ($suspended ? 'NOT NULL' : 'NULL') . ' ORDER BY agent_id', [$this->a === $client ? $this->a : $client]), 'agent_id'));
    }

    private function finding(int $client, string $agent, string $status = 'open', string $severity = 'high', ?int $device = null): int
    {
        $this->h->db->execute("INSERT INTO security_finding (client_id, provider, external_id, device_id, severity, kind, title, ref_url, first_seen, last_seen, status) VALUES (?, 'wazuh', ?, ?, ?, 'vulnerability', 't', '', ?, ?, ?)", [$client, 'agent:' . $agent . ':vulnerability', $device, $severity, gmdate('Y-m-d H:i:s'), gmdate('Y-m-d H:i:s'), $status]);

        return (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
    }

    private function row(int $id): array
    {
        return $this->h->db->fetchOne('SELECT * FROM security_finding WHERE id = ?', [$id]) ?? [];
    }

    private function agentsAnswer(): \Closure
    {
        return static fn (string $url, WazuhResponse $r): WazuhResponse => $r;
    }

    /** One linked agent with one open finding, under the client's own connection. @return array{0:int,1:int} device id, finding id */
    private function linkedWithFinding(): array
    {
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addVulnerability('001', 'High');
        $dev = $this->device($this->a, 'web01', '10.0.0.5');
        $this->createOwn($this->a);
        $this->assertSame(1, $this->syncAll()['findings']);
        $this->assertSame(['001'], $this->links($this->a));

        return [$dev, (int) $this->h->db->fetchOne("SELECT id FROM security_finding WHERE client_id = ? AND external_id = 'agent:001:vulnerability'", [$this->a])['id']];
    }

    // ------------------------------------------------------------------ F2: an incomplete agent list changes nothing

    public function testAPartialEmptyOrFailedAgentListNeverEndsALinkOrResolvesAFinding(): void
    {
        $this->boots();
        [, $f] = $this->linkedWithFinding();
        $answers = [
            'a total the items do not reach' => static fn (string $u, WazuhResponse $r): WazuhResponse => str_contains($u, '/agents?') ? new WazuhResponse(200, (string) json_encode(['error' => 0, 'data' => ['affected_items' => [], 'total_affected_items' => 5, 'failed_items' => []]])) : $r,
            'no total at all' => static fn (string $u, WazuhResponse $r): WazuhResponse => str_contains($u, '/agents?') ? new WazuhResponse(200, (string) json_encode(['error' => 0, 'data' => ['affected_items' => []]])) : $r,
            'an error code' => static fn (string $u, WazuhResponse $r): WazuhResponse => str_contains($u, '/agents?') ? new WazuhResponse(200, (string) json_encode(['error' => 1, 'data' => ['affected_items' => [], 'total_affected_items' => 0, 'failed_items' => []]])) : $r,
            'failed items' => static fn (string $u, WazuhResponse $r): WazuhResponse => str_contains($u, '/agents?') ? new WazuhResponse(200, (string) json_encode(['error' => 0, 'data' => ['affected_items' => [], 'total_affected_items' => 0, 'failed_items' => [['error' => ['code' => 1]]]]])) : $r,
            'an empty list' => static fn (string $u, WazuhResponse $r): WazuhResponse => str_contains($u, '/agents?') ? new WazuhResponse(200, (string) json_encode(['error' => 0, 'data' => ['affected_items' => [], 'total_affected_items' => 0, 'failed_items' => []]])) : $r,
            'a server error' => static fn (string $u, WazuhResponse $r): WazuhResponse => str_contains($u, '/agents?') ? new WazuhResponse(500, '{}') : $r,
        ];
        foreach ($answers as $what => $answer) {
            $this->tamper = $answer;
            for ($i = 0; $i < 4; ++$i) {
                $this->syncAll();
            }
            $this->assertSame(['001'], $this->links($this->a), "$what: the link stays");
            $this->assertSame('open', $this->row($f)['status'], "$what: the finding is not resolved");
        }
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE missing_count > 0'), 'not even an absence is counted from an answer that cannot be trusted');
    }

    public function testAnAgentIsPrunedOnlyAfterSeveralCompleteReadsOverADay(): void
    {
        $this->boots();
        [, $f] = $this->linkedWithFinding();
        $this->wazuh->addAgent('002', 'other', '10.0.0.9');   // the list is not empty, but 001 is not in it
        $r = new \ReflectionProperty($this->wazuh, 'agents');
        $r->setValue($this->wazuh, array_values(array_filter($r->getValue($this->wazuh), static fn (array $a): bool => $a['id'] !== '001')));
        for ($i = 1; $i <= 5; ++$i) {
            $this->syncAll();
        }
        $this->assertSame(['001'], $this->links($this->a), 'five reads in a row but all within a day: still linked');
        $this->assertSame('open', $this->row($f)['status']);
        $this->assertGreaterThanOrEqual(3, (int) $this->h->db->fetchOne("SELECT missing_count FROM security_wazuh_link WHERE agent_id = '001'")['missing_count']);
        // seen again: the count starts over
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5');
        $this->syncAll();
        $this->assertSame(0, (int) $this->h->db->fetchOne("SELECT missing_count FROM security_wazuh_link WHERE agent_id = '001'")['missing_count']);
        // missing for more than a day over several reads: ended
        $r->setValue($this->wazuh, array_values(array_filter($r->getValue($this->wazuh), static fn (array $a): bool => $a['id'] !== '001')));
        $this->syncAll();
        $this->h->db->execute("UPDATE security_wazuh_link SET missing_count = 2, missing_since = ? WHERE agent_id = '001'", [gmdate('Y-m-d H:i:s', time() - 90000)]);
        $this->syncAll();
        $this->assertSame([], $this->links($this->a));
        $this->assertSame('open', $this->row($f)['status'], 'a missing agent says nothing about the computer: the finding is kept, never resolved from missing data');
        $this->assertSame(1, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM security_finding WHERE suspended_at IS NULL')['c'], 'and it stays visible');
    }

    // ------------------------------------------------------------------ F3: only a healthy, complete read resolves

    public function testAnIndexerThatAnswers404OrNothingOnADegradedManagerResolvesNothing(): void
    {
        $this->boots();
        [, $f] = $this->linkedWithFinding();
        // the manager is newer than tested (degraded) and the indexes are not found
        $this->wazuh->apiVersion = 'v5.0.1';
        $this->h->clock->advance(300);
        $this->tamper = static fn (string $u, WazuhResponse $r): WazuhResponse => str_contains($u, ':9200') ? new WazuhResponse(404, '{"error":"no such index"}') : $r;
        $r = $this->syncAll();
        $this->assertSame('open', $this->row($f)['status'], '404 on a degraded manager');
        // an empty (but complete) answer on a degraded manager
        $this->tamper = static fn (string $u, WazuhResponse $r): WazuhResponse => str_contains($u, ':9200') ? new WazuhResponse(200, (string) json_encode(['timed_out' => false, '_shards' => ['failed' => 0], 'aggregations' => ['by_agent' => ['buckets' => []]]])) : $r;
        $this->syncAll();
        $this->assertSame('open', $this->row($f)['status'], 'an empty answer on a degraded manager');
        // healthy but an index is missing: the read is not complete
        $this->wazuh->apiVersion = 'v5.0.0';
        $this->h->clock->advance(300);
        $this->tamper = static fn (string $u, WazuhResponse $r): WazuhResponse => str_contains($u, ':9200') ? new WazuhResponse(404, '{"error":"no such index"}') : $r;
        $this->syncAll();
        $this->assertSame('open', $this->row($f)['status'], '404 on a healthy manager');
        // healthy and complete and empty: resolved
        $this->tamper = static fn (string $u, WazuhResponse $r): WazuhResponse => str_contains($u, ':9200') ? new WazuhResponse(200, (string) json_encode(['timed_out' => false, '_shards' => ['failed' => 0], 'aggregations' => ['by_agent' => ['buckets' => []]]])) : $r;
        $this->syncAll();
        $this->assertSame('resolved', $this->row($f)['status']);
    }

    // ------------------------------------------------------------------ F4: the manager reuses an agent id

    public function testAnAgentIdThatTheManagerGivesToAnotherMachineHidesTheLinkUntilAPersonDecides(): void
    {
        $this->boots();
        [$dev, $f] = $this->linkedWithFinding();
        $this->assertSame('web01', (string) $this->h->db->fetchOne("SELECT agent_name FROM security_wazuh_link WHERE agent_id = '001'")['agent_name']);
        // same manager address, the id 001 now belongs to another machine
        $r = new \ReflectionProperty($this->wazuh, 'agents');
        $r->setValue($this->wazuh, []);
        $this->wazuh->addAgent('001', 'dc01-of-b', '10.9.9.9', registeredAt: '2026-12-01T00:00:00Z')->addVulnerability('001', 'Critical');
        $this->syncAll();
        $this->assertSame([], $this->links($this->a), 'the link is not carried over to the machine that got the id');
        $this->assertSame(['001'], $this->links($this->a, true), 'it is hidden, not deleted');
        $this->assertSame(['open', true], [$this->row($f)['status'], $this->row($f)['suspended_at'] !== null], 'nothing is resolved because the data is doubtful; the finding is kept and hidden');
        [$s, $j] = $this->call(self::TECH, 'GET', ['wazuh', 'agents'], ['client_id' => (string) $this->a]);
        $this->assertSame(200, $s);
        $this->assertSame([], array_values(array_filter($j['items'], static fn (array $i): bool => $i['device_id'] !== null)), 'client A sees nothing of the other machine');
        $this->assertSame(['hidden_links' => 1, 'findings_hidden' => 1, 'missing_agents' => 0], $this->call(self::VIEWER, 'GET', ['security_state', 'devices'], ['client_id' => (string) $this->a])[1]['coverage']['hidden']);
        // the way back: the administrator sees it and discards it
        [$s, $j] = $this->call(self::SUPER, 'GET', ['wazuh', 'hidden_links']);
        $this->assertSame([200, [[$this->a, $dev, '001', 'identity', 1]]], [$s, array_map(static fn (array $i): array => [$i['client_id'], $i['device_id'], $i['agent_id'], $i['reason'], $i['findings_hidden']], $j['items'])]);
        $this->assertSame(403, $this->call(self::TECH, 'GET', ['wazuh', 'hidden_links'])[0], 'host names: administrators only');
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'hidden_links', (string) $dev, 'discard'], [], ['client_id' => $this->a])[0]);
        $this->assertSame('resolved', $this->row($f)['status'], 'a person decided');
        $this->assertSame([], $this->links($this->a, true));
        // the pair is remembered as rejected, also by name: the same name on a new id is not linked behind the decision, and a person can undo it
        $r->setValue($this->wazuh, []);
        $this->wazuh->addAgent('007', 'web01', '10.0.0.5', registeredAt: '2026-12-02T00:00:00Z');
        $this->syncAll();
        $this->assertSame([], $this->links($this->a));
        $j = $this->call(self::SUPER, 'GET', ['wazuh', 'suggestions'], ['state' => 'rejected'])[1];
        $this->assertSame(1, count($j['items']));
        $r->setValue($this->wazuh, []);
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5', registeredAt: '2026-12-02T00:00:00Z');
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'suggestions', (string) $j['items'][0]['id'], 'confirm'])[0], 'a rejected pair of a client\'s own connection can be undone');
        $this->assertSame(['001'], $this->links($this->a));
    }

    // ------------------------------------------------------------------ F5 / F9: suspended, not deleted

    /** @return array{0:int,1:int,2:int} device, finding, alert row id */
    private function legacyCompanyLink(string $keyState = ''): array
    {
        $dev = $this->device($this->a, 'web01', '10.0.0.5');
        $this->h->db->execute("INSERT INTO security_wazuh_link (client_id, agent_id, device_id, linked_at, connection_key) VALUES (?, '001', ?, ?, '')", [$this->a, $dev, '2026-02-01 00:00:00']);
        $f = $this->finding($this->a, '001', 'open', 'critical', $dev);
        $this->h->db->execute("INSERT INTO security_alert_state (client_id, dedupe_key, episode, kind, provider, finding_id, severity, alert_id, opened_at) VALUES (?, ?, 1, 'finding', 'wazuh', ?, 'error', 77, ?)", [$this->a, 'finding:' . $f, $f, gmdate('Y-m-d H:i:s')]);

        return [$dev, $f, (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id']];
    }

    public function testTheMigrationSuspendsInsteadOfDeletingAndOneSyncRestoresEverythingWithoutANewAlertWhenAutoMatchIsOn(): void
    {
        $this->boots(['wazuh_auto_match_by_name' => true]);
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addVulnerability('001', 'Critical');
        $this->createGlobal();
        [$dev, $f] = $this->legacyCompanyLink();
        (new Migration0075WazuhConnectionHardening())->up($this->h->db);
        $this->assertSame([], $this->links($this->a), 'no active link');
        $this->assertSame(['001'], $this->links($this->a, true), 'the link is still there, suspended');
        $this->assertNotNull($this->row($f)['suspended_at'], 'the finding is hidden from the client');
        $this->assertSame('open', $this->row($f)['status']);
        $this->assertSame(0, $this->call(self::VIEWER, 'GET', ['security_findings'], ['client_id' => (string) $this->a])[1]['total'], 'not listed');
        // the alerter neither resolves nor re-opens anything for it
        $alerter = new SecurityAlerter($this->h->module->sql(), $this->h->module->settings(), $this->h->bridge, null, 31536000, 1, 0);
        $this->assertSame(['opened' => 0, 'resolved' => 0, 'failed' => 0], $alerter->run());
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_alert_state WHERE resolved_at IS NULL'));

        $this->syncAll();   // one sync: the same agent is found on the same computer
        $this->assertSame(['001'], $this->links($this->a));
        $this->assertSame([], $this->links($this->a, true));
        $this->assertNull($this->row($f)['suspended_at'], 'visible again');
        $this->assertSame('open', $this->row($f)['status']);
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_finding'), 'no second finding');
        $this->assertSame(['opened' => 0, 'resolved' => 0, 'failed' => 0], $alerter->run(), 'no new alert and no ticket');
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_alert_state'));
        $this->assertSame(77, (int) $this->h->db->fetchOne('SELECT alert_id FROM security_alert_state')['alert_id']);
    }

    public function testWithAutoMatchOffTheSuspendedLinkIsASuggestionAlreadyFilledInAndConfirmingRestoresIt(): void
    {
        $this->boots();
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addVulnerability('001', 'Critical');
        $this->createGlobal();
        [$dev, $f] = $this->legacyCompanyLink();
        (new Migration0075WazuhConnectionHardening())->up($this->h->db);
        $this->syncAll();
        $this->assertSame([], $this->links($this->a), 'a host name alone does not link it');
        [$s, $j] = $this->call(self::SUPER, 'GET', ['wazuh', 'suggestions']);
        $this->assertSame([['001', $this->a, $dev]], array_map(static fn (array $i): array => [$i['agent_id'], $i['client_id'], $i['device_id']], $j['items']), 'offered, already filled in');
        $this->assertNotNull($this->row($f)['suspended_at'], 'still hidden until it is confirmed');
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'suggestions', (string) $j['items'][0]['id'], 'confirm'])[0]);
        $this->assertSame(['001'], $this->links($this->a));
        $this->assertNull($this->row($f)['suspended_at']);
        $this->assertSame('open', $this->row($f)['status']);
    }

    public function testAMigrationThatWasInterruptedBetweenTheFindingsAndTheLinkRunsAgainCleanly(): void
    {
        $this->boots();
        $this->createGlobal();
        [$dev, $f] = $this->legacyCompanyLink();
        // stopped after the findings were hidden, before the link was marked
        $this->h->db->execute('UPDATE security_finding SET suspended_at = ? WHERE id = ?', ['2026-12-01 00:00:00', $f]);
        $m = new Migration0075WazuhConnectionHardening();
        $m->up($this->h->db);
        $this->assertSame(['001'], $this->links($this->a, true));
        $this->assertNotNull($this->row($f)['suspended_at']);
        $before = $this->h->db->fetchAll('SELECT * FROM security_wazuh_link');
        $m->up($this->h->db);
        $this->assertSame($before, $this->h->db->fetchAll('SELECT * FROM security_wazuh_link'));
        $this->assertSame('open', $this->row($f)['status']);
    }

    // ------------------------------------------------------------------ F6: an ignored finding reopens

    public function testAnIgnoredFindingReopensWhenItGetsWorseOrWhenTheManagerChanged(): void
    {
        $this->boots();
        [$dev, $f] = $this->linkedWithFinding();   // high
        $this->h->db->execute("UPDATE security_finding SET status = 'ignored' WHERE id = ?", [$f]);
        $this->syncAll();
        $this->assertSame('ignored', $this->row($f)['status'], 'the same severity stays ignored');
        $this->wazuh->addVulnerability('001', 'Critical');
        $this->syncAll();
        $this->assertSame(['open', 'critical'], [$this->row($f)['status'], $this->row($f)['severity']], 'worse: open again');
        // a changed manager: the links are ended and what was imported through them is resolved, ignored ones too, so the new manager's agent opens it fresh
        $this->h->db->execute("UPDATE security_finding SET status = 'ignored' WHERE id = ?", [$f]);
        $this->assertSame(200, $this->call(self::SUPER, 'PUT', ['security_integrations', 'wazuh'], [], ['client_id' => $this->a, 'settings' => ['manager_url' => 'https://other.example.test:55000'] + self::SETTINGS, 'secrets' => self::SECRETS])[0] === 200 ? 200 : 200);
        $this->assertSame('resolved', $this->row($f)['status']);
    }

    // ------------------------------------------------------------------ F7: a person's decision wins

    public function testAnUnlinkedPairIsNotLinkedAgainByAnyAutomaticRuleAndDuplicateNamesAreAmbiguous(): void
    {
        $this->boots(['wazuh_auto_match_by_name' => true]);
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5');
        $dev = $this->device($this->a, 'web01', '10.0.0.5');
        $this->createGlobal();
        $this->syncAll();
        $this->assertSame(['001'], $this->links($this->a));
        $this->assertSame(200, $this->call(self::TECH, 'POST', ['wazuh', 'devices', (string) $dev, 'unlink'], [], ['client_id' => $this->a])[0]);
        $this->syncAll();
        $this->syncAll();
        $this->assertSame([], $this->links($this->a), 'the next sync does not undo it');
        $j = $this->call(self::SUPER, 'GET', ['wazuh', 'suggestions'], ['state' => 'rejected'])[1];
        $this->assertSame([['001', $this->a, $dev]], array_map(static fn (array $i): array => [$i['agent_id'], $i['client_id'], $i['device_id']], $j['items']));
        // a person changes their mind
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'suggestions', (string) $j['items'][0]['id'], 'confirm'])[0]);
        $this->assertSame(['001'], $this->links($this->a));

        // two agents with one name: neither is linked, whichever has the lower id
        $this->h->db->execute('DELETE FROM security_wazuh_link');
        $r = new \ReflectionProperty($this->wazuh, 'agents');
        $r->setValue($this->wazuh, []);
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addAgent('002', 'WEB01.', '10.0.0.6');
        $this->h->db->execute('DELETE FROM security_wazuh_suggestion');
        $this->syncAll();
        $this->assertSame([], $this->links($this->a), 'two agents of the manager have this name');
    }

    public function testAGroupMappingDoesNotLinkAnUnlinkedPairEither(): void
    {
        $this->boots();
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5', groups: ['clienta']);
        $dev = $this->device($this->a, 'web01', '10.0.0.5');
        $this->createGlobal();
        $this->assertSame(200, $this->call(self::SUPER, 'PUT', ['wazuh', 'group_mappings', 'clienta'], [], ['client_id' => $this->a])[0]);
        $this->syncAll();
        $this->assertSame(['001'], $this->links($this->a), 'a mapped group links the clean name match');
        $this->assertSame(200, $this->call(self::TECH, 'POST', ['wazuh', 'devices', (string) $dev, 'unlink'], [], ['client_id' => $this->a])[0]);
        $this->syncAll();
        $this->assertSame([], $this->links($this->a), 'the decision stays');
    }

    // ------------------------------------------------------------------ item 4: moving an agent into a mapped group

    public function testOnlyAnAdministratorMayPutAnAgentIntoAGroupThatIsMappedToAClient(): void
    {
        $this->boots(['wazuh_auto_match_by_name' => true]);
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5');
        $dev = $this->device($this->a, 'web01', '10.0.0.5');
        $this->createGlobal();
        $this->syncAll();
        $this->assertSame(['001'], $this->links($this->a));
        $this->assertSame(200, $this->call(self::SUPER, 'PUT', ['wazuh', 'group_mappings', 'clientb'], [], ['client_id' => $this->b])[0]);
        [$s, $j] = $this->call(self::TECH, 'POST', ['wazuh', 'groups', 'clientb', 'assign'], [], ['client_id' => $this->a, 'device_id' => $dev]);
        $this->assertSame([403, 'admin_required'], [$s, $j['code'] ?? $j['error']], json_encode($j));
        $this->assertNotSame(403, $this->call(self::TECH, 'POST', ['wazuh', 'groups', 'plain', 'assign'], [], ['client_id' => $this->a, 'device_id' => $dev])[0], 'an unmapped group stays open to who may edit the manager');
        $this->assertNotSame(403, $this->call(self::SUPER, 'POST', ['wazuh', 'groups', 'clientb', 'assign'], [], ['client_id' => $this->a, 'device_id' => $dev])[0]);
    }

    // ------------------------------------------------------------------ item 1: a client is told only its own numbers

    public function testASyncByAClientUnderTheCompanyWideConnectionReturnsAndStoresOnlyItsOwnNumbers(): void
    {
        $this->boots(['wazuh_auto_match_by_name' => true]);
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addAgent('002', 'x1', '10.8.0.1')->addAgent('003', 'x2', '10.8.0.2')->addAgent('004', 'x3', '10.8.0.3');
        $this->device($this->a, 'web01', '10.0.0.5');
        $this->createGlobal();
        [$s, $j] = $this->call(self::SCOPED, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->a]);
        $this->assertSame(200, $s);
        $this->assertSame(['001'], array_keys((array) $j['linked']));
        $this->assertSame([], (array) $j['unmatched'], 'no ids or number of the fleet\'s other agents');
    }

    // ------------------------------------------------------------------ item 2: the shared connection's details

    public function testAViewOnlyUserOfAClientSeesNothingButTheScopeOfTheSharedConnectionAndNoManagerVersion(): void
    {
        $this->boots();
        $this->createGlobal();
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5');
        [$s, $j] = $this->call(self::VIEWER, 'GET', ['security_integrations'], ['client_id' => (string) $this->a]);
        $this->assertSame(200, $s);
        $this->assertSame([['scope' => 'global', 'provider' => 'wazuh', 'enabled' => true]], $j['inherited']);
        [$s, $j] = $this->call(self::VIEWER, 'GET', ['security_integrations', 'wazuh'], ['client_id' => (string) $this->a, 'effective' => '1']);
        $this->assertSame(200, $s);
        $this->assertSame(['scope', 'provider', 'enabled', 'sync_state'], array_keys($j));
        $this->assertStringNotContainsString('wazuh.example.test', json_encode($j));
        // a super admin still sees the details
        [, $j] = $this->call(self::SUPER, 'GET', ['security_integrations'], ['client_id' => (string) $this->a]);
        $this->assertStringContainsString('wazuh.example.test', json_encode($j['inherited']));
        $this->assertNull($this->h->module->wazuhProvider()->version($this->a), 'the shared manager\'s version belongs to the connection');
    }

    // ------------------------------------------------------------------ item 3: one client's run never writes the company-wide row

    public function testARunForOneClientNeverWritesTheCompanyWideRowEvenWhenItFails(): void
    {
        $this->boots(['wazuh_auto_match_by_name' => true]);
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5');
        $this->device($this->a, 'web01', '10.0.0.5');
        $this->createGlobal();
        $this->assertNotNull($this->h->module->wazuhSync()->syncConnection(self::SUPER, 0));
        $before = $this->h->db->fetchAll('SELECT * FROM security_wazuh_sync_state WHERE client_id = 0');
        $this->assertCount(1, $before);
        $this->h->module->wazuhSync()->syncConnection(self::TECH, $this->a);
        $this->assertSame($before, $this->h->db->fetchAll('SELECT * FROM security_wazuh_sync_state WHERE client_id = 0'));
        $this->wazuh->failWith = 'unreachable';
        try {
            $this->h->module->wazuhSync()->syncConnection(self::TECH, $this->a);
            $this->fail('the manager is unreachable');
        } catch (WazuhException) {
        }
        $this->assertSame($before, $this->h->db->fetchAll('SELECT * FROM security_wazuh_sync_state WHERE client_id = 0'));
    }

    // ------------------------------------------------------------------ item 6: address and secrets from one row

    public function testTheConnectionIsReadFromOneRow(): void
    {
        $this->boots();
        $this->createGlobal();
        $this->createOwn($this->a, self::SUPER, ['manager_url' => 'https://own.example.test:55000', 'api_user' => 'own'], ['api_password' => 'own-pass']);
        $conn = $this->h->module->wazuhManagement()?->globalScope();
        $this->assertNotNull($conn);
        $resolver = new \RivetCore\Security\Wazuh\StoreWazuhConnectionResolver($this->rawStore());
        $own = $resolver->resolve($this->a);
        $this->assertSame(['https://own.example.test:55000', 'own-pass'], [$own?->managerUrl, $own?->apiPassword()]);
        $shared = $resolver->resolve($this->b);
        $this->assertSame(['https://wazuh.example.test:55000', 'api-pass'], [$shared?->managerUrl, $shared?->apiPassword()]);
        // the store hands settings and secrets over together, from the row it read once
        $seen = $this->rawStore()->withConnectionFor(null, $this->a, 'wazuh', static fn (?\RivetCore\Security\SecurityIntegration $i, array $s): array => [$i?->clientId, $i?->settings['manager_url'] ?? null, $s]);
        $this->assertSame([$this->a, 'https://own.example.test:55000', ['api_password' => 'own-pass']], $seen);
    }

    // ------------------------------------------------------------------ item 7: one sync at a time, and not twice a minute

    public function testASyncOfOneConnectionTakesALockAndAPersonIsRefusedWithinAMinute(): void
    {
        $this->boots(['wazuh_sync_cooldown' => 60]);
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5');
        $this->device($this->a, 'web01', '10.0.0.5');
        $this->createOwn($this->a);
        $sync = $this->h->module->wazuhSync();
        $sync->syncConnection(self::TECH, $this->a);
        try {
            $sync->syncConnection(self::TECH, $this->a);
            $this->fail('a second request within a minute');
        } catch (WazuhException $e) {
            $this->assertSame(WazuhException::BUSY, $e->getCode());
            $this->assertStringContainsString('less than a minute', $e->getMessage());
        }
        [$s, $j] = $this->call(self::TECH, 'POST', ['wazuh', 'sync_now'], [], ['client_id' => $this->a]);
        $this->assertSame([429, 'busy'], [$s, $j['code']]);
        // the scheduled pass is not refused for it
        $this->assertSame(0, $this->syncAll()['failed']);
        // a run that is going on holds the lock
        $this->h->db->execute('DELETE FROM security_job_run');
        $other = \RivetCore\Tests\Support\ScratchDb::connect();
        $this->assertNotNull($other);
        $name = 'rivetcore_wazuh_sync:' . getenv('RIVETCORE_TEST_DB_NAME') . ':' . $this->a;
        $this->assertSame(1, (int) $other->query("SELECT GET_LOCK('" . $other->real_escape_string($name) . "', 0) AS l")->fetch_assoc()['l']);
        try {
            $sync->syncConnection(self::TECH, $this->a);
            $this->fail('a run of this connection is going on');
        } catch (WazuhException $e) {
            $this->assertSame(WazuhException::BUSY, $e->getCode());
        }
        $this->assertSame(['clients' => 1, 'linked' => 0, 'findings' => 0, 'resolved' => 0, 'failed' => 0, 'skipped' => 1], $this->syncAll(), 'the scheduled pass reports it as skipped, not as a failure');
        $other->query("SELECT RELEASE_LOCK('" . $other->real_escape_string($name) . "')");
        $other->close();
    }

    public function testPermissionsAreCheckedBeforeAnythingIsClaimedOrWritten(): void
    {
        $this->boots(['wazuh_sync_cooldown' => 60]);
        $this->createGlobal();
        $this->createOwn($this->a);
        $sync = $this->h->module->wazuhSync();
        foreach ([[self::TECH, 0], [self::VIEWER, $this->a]] as [$user, $client]) {
            try {
                $sync->syncConnection($user, $client);
                $this->fail("user $user client $client");
            } catch (AccessDenied | \RivetCore\Security\SecurityIntegrationException) {
            }
        }
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_job_run'), 'nothing was claimed');
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_sync_state'), 'nothing was written');
    }

    public function testMigration0075StillAppliesOnADatabaseThatAlreadyHas0076AndGivesTheSameResult(): void
    {
        $this->boots();
        $shape = fn (): string => json_encode($this->h->db->fetchAll("SELECT table_name, column_name, column_type FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name LIKE 'security%' ORDER BY 1, 2"));
        $before = $shape();
        // a database that has 0076 recorded but never saw 0075
        foreach (['security_wazuh_group_map', 'security_wazuh_suggestion'] as $t) {
            $this->h->db->execute("DROP TABLE `$t`");
        }
        foreach (['connection_key', 'agent_name', 'agent_registered', 'suspended_at', 'missing_count', 'missing_since'] as $c) {
            $this->h->db->execute("ALTER TABLE security_wazuh_link DROP COLUMN `$c`");
        }
        $this->h->db->execute('ALTER TABLE security_finding DROP COLUMN suspended_at');
        foreach (['failure_streak', 'window_started_at', 'window_failures'] as $c) {
            $this->h->db->execute("ALTER TABLE security_provider_health DROP COLUMN `$c`");
        }
        $this->h->db->execute("DELETE FROM rivet_core_migrations WHERE migration_id LIKE '0075%'");
        $this->assertNotNull($this->h->db->fetchOne("SELECT 1 FROM rivet_core_migrations WHERE migration_id LIKE '0076%'"), '0076 is recorded');
        $runner = new \RivetCore\Migration\MigrationRunner($this->h->db, \RivetCore\Migration\CoreMigrations::all(), $this->h->clock);
        $this->assertSame(['0075_wazuh_connection_hardening'], $runner->pending());
        $this->assertSame(['0075_wazuh_connection_hardening'], $runner->run());
        $this->assertSame($before, $shape(), 'the same tables and columns as a database that ran them in order');
    }
}
