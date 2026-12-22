<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use RivetCore\Security\HealthStatus;
use RivetCore\Security\ProviderHealth;
use RivetCore\Security\SecurityAlerter;
use RivetCore\Security\SecurityProviderHealthStore;

/** Alert storms: failures in a row before a provider alert, a cooldown, one alert for a shared connection, grouped ClamAV detections, one alerter at a time. */
final class SecurityAlertStormTest extends WazuhHardeningTestCase
{
    protected function setUp(): void
    {
        $this->boot();
    }

    private function alerter(int $failures = 3, int $cooldown = 3600): SecurityAlerter
    {
        return new SecurityAlerter($this->h->module->sql(), $this->h->module->settings(), $this->h->bridge, null, 604800, $failures, $cooldown);
    }

    private function health(int $client, HealthStatus $s, string $msg = 'x'): void
    {
        (new SecurityProviderHealthStore($this->h->module->sql()))->record($client, 'wazuh', new ProviderHealth($s, $msg));
    }

    private function finding(int $client, string $provider, string $ext, ?int $device, string $severity = 'high', string $kind = 'threat', string $firstSeen = 'now'): int
    {
        $at = gmdate('Y-m-d H:i:s', $firstSeen === 'now' ? time() : (int) strtotime($firstSeen));
        $this->h->db->execute('INSERT INTO security_finding (client_id, provider, external_id, device_id, severity, kind, title, ref_url, first_seen, last_seen, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [$client, $provider, $ext, $device, $severity, $kind, 'Eicar ' . $ext, '', $at, gmdate('Y-m-d H:i:s'), 'open']);

        return (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
    }

    public function testAProviderOnlyAlertsAfterSeveralFailedChecksInARow(): void
    {
        $this->createOwn($this->a);
        $a = $this->alerter();
        $this->health($this->a, HealthStatus::Down);
        $this->health($this->a, HealthStatus::Down);
        $this->assertSame(0, $a->run()['opened'], 'two failures are not an incident');
        $this->health($this->a, HealthStatus::Ok);
        $this->health($this->a, HealthStatus::Down);
        $this->health($this->a, HealthStatus::Down);
        $this->assertSame(0, $a->run()['opened'], 'a good check in between starts the count again');
        $this->health($this->a, HealthStatus::Degraded);
        $this->assertSame(1, $a->run()['opened'], 'three in a row (down or degraded)');
        $this->assertSame(0, $a->run()['opened']);
    }

    public function testAFlappingProviderDoesNotOpenAlertAfterAlert(): void
    {
        $this->createOwn($this->a);
        $a = $this->alerter(1, 3600);
        $this->health($this->a, HealthStatus::Down);
        $this->assertSame(1, $a->run()['opened']);
        $this->health($this->a, HealthStatus::Ok);
        $this->assertSame(1, $a->run()['resolved']);
        $this->health($this->a, HealthStatus::Down);
        $this->assertSame(0, $a->run()['opened'], 'inside the cooldown the condition does not open a new alert');
        $this->h->db->execute('UPDATE security_alert_state SET resolved_at = ?', [gmdate('Y-m-d H:i:s', time() - 7200)]);
        $this->assertSame(1, $a->run()['opened'], 'after the cooldown it does, if it still holds');
    }

    public function testASharedConnectionRaisesOneAlertNotOnePerClientAndItCarriesNoFleetNumbers(): void
    {
        $this->createGlobal();
        $this->device($this->a, 'a1');
        $this->device($this->b, 'b1');
        $store = new SecurityProviderHealthStore($this->h->module->sql());
        $this->health(0, HealthStatus::Down, '37 of 40 agents active. Wazuh 5.0.1 is newer than the tested version https://wazuh.example.test:55000');
        foreach ([$this->a, $this->b] as $c) {
            $this->health($c, HealthStatus::Down, 'The company-wide Wazuh connection is not working. Ask an administrator.');
        }
        $a = $this->alerter(1);
        $this->assertSame(1, $a->run()['opened']);
        $keys = $this->h->bridge->alertKeys();
        $this->assertSame(['security:0:provider:wazuh:1'], $keys);
        $alert = $this->alerts()[0];
        $this->assertSame(0, $alert['client_id']);
        $this->assertDoesNotMatchRegularExpression('/37|40|5\.0\.1|wazuh\.example|agents active/', $alert['message']);
        // a client with a connection of its own still alerts for itself
        $this->createOwn($this->a);
        $this->health($this->a, HealthStatus::Down, 'refused');
        $this->assertSame(1, $a->run()['opened']);
        // the shared alert resolves once, when the connection is healthy again
        $this->health(0, HealthStatus::Ok);
        $this->assertSame(1, $a->run()['resolved']);
    }

    public function testManyClamAvDetectionsOnOneDeviceShareOneAlertThatSaysHowManyAndNoDetectionIsDropped(): void
    {
        $dev = $this->device($this->a, 'laptop');
        $other = $this->device($this->a, 'desktop');
        $ids = [];
        for ($i = 1; $i <= 12; ++$i) {
            $ids[] = $this->finding($this->a, 'clamav', "f$i", $dev, 'critical');
        }
        $this->finding($this->a, 'clamav', 'solo', $other, 'high');
        $w = $this->finding($this->a, 'wazuh', 'w1', $dev, 'high', 'vulnerability');
        $a = $this->alerter();
        $this->assertSame(3, $a->run()['opened'], 'one grouped alert, one single detection, one Wazuh finding');
        $msgs = array_map(static fn (array $a): string => (string) $a['message'], $this->alerts());
        $grouped = array_values(array_filter($msgs, static fn (string $m): bool => str_contains($m, '12')));
        $this->assertCount(1, $grouped);
        $this->assertStringContainsString('12 files', $grouped[0]);
        $this->assertStringContainsString('laptop', $grouped[0]);
        $this->assertSame(0, $a->run()['opened'], 'nothing is alerted twice');
        $this->assertSame(13 + 1, $this->rows("SELECT COUNT(*) c FROM security_alert_state WHERE kind = 'finding'"), 'every detection has its own state row');

        // a detection that arrives later is alerted too (as a group of its own), never swallowed
        $late = $this->finding($this->a, 'clamav', 'late', $dev, 'critical');
        $this->finding($this->a, 'clamav', 'late2', $dev, 'critical');
        $this->assertSame(1, $a->run()['opened']);
        $this->assertSame(0, $this->rows("SELECT COUNT(*) c FROM security_finding f WHERE f.status = 'open' AND f.severity IN ('high','critical') AND NOT EXISTS (SELECT 1 FROM security_alert_state s WHERE s.finding_id = f.id AND s.alert_id > 0)"));

        // the grouped alert resolves with its last finding, once
        foreach ($ids as $i => $id) {
            $this->h->db->execute("UPDATE security_finding SET status = 'resolved' WHERE id = ?", [$id]);
            $r = $a->run();
            $this->assertSame($i === 11 ? 1 : 0, $r['resolved'], "after finding $i");
        }
        $this->assertCount(1, $this->h->bridge->autoClosedAlerts());
    }

    public function testAReinfectionAfterAResolvedGroupedAlertOpensANewAlert(): void
    {
        $dev = $this->device($this->a, 'laptop');
        $ids = [];
        foreach (['f1', 'f2', 'f3'] as $e) {
            $ids[] = $this->finding($this->a, 'clamav', $e, $dev, 'critical');
        }
        $a = $this->alerter();
        $this->assertSame(1, $a->run()['opened'], 'three detections, one grouped alert');
        // all resolved: the grouped alert is resolved; the bridge (like an edition's) answers a key it knows with the old alert, even a resolved one
        foreach ($ids as $id) {
            $this->h->db->execute("UPDATE security_finding SET status = 'resolved' WHERE id = ?", [$id]);
        }
        $this->assertSame(1, $a->run()['resolved']);
        // the same files are found again (the sync reopens a resolved finding)
        foreach ($ids as $id) {
            $this->h->db->execute("UPDATE security_finding SET status = 'open' WHERE id = ?", [$id]);
        }
        $r = $a->run();
        $this->assertSame(1, $r['opened'], 'a new detection after a resolved one opens a new alert');
        $open = array_values(array_filter($this->alerts(), static fn (array $x): bool => $x['status'] !== 'resolved'));
        $this->assertCount(1, $open, 'the new alert is not the resolved one');
        $this->assertSame(2, count($this->alerts()));
        // and once more
        foreach ($ids as $id) {
            $this->h->db->execute("UPDATE security_finding SET status = 'resolved' WHERE id = ?", [$id]);
        }
        $a->run();
        foreach ($ids as $id) {
            $this->h->db->execute("UPDATE security_finding SET status = 'open' WHERE id = ?", [$id]);
        }
        $this->assertSame(1, $a->run()['opened']);
        $this->assertSame(3, count($this->alerts()));
    }

    public function testAProviderThatFlapsStillAlertsAndTheAlertHoldsUntilItIsQuiet(): void
    {
        $this->createOwn($this->a);
        $a = $this->alerter(3, 0);
        // down, down, ok, over and over: the streak never reaches 3, the failures of the window do
        foreach ([1, 2, 3, 4] as $_) {
            $this->health($this->a, HealthStatus::Down);
            $this->health($this->a, HealthStatus::Down);
            $this->health($this->a, HealthStatus::Ok);
        }
        $this->assertSame(1, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM security_provider_health WHERE failure_streak < 3 AND window_failures >= 5')['c'], 'the streak never got to 3 but eight checks failed');
        $this->assertSame(1, $a->run()['opened'], 'a connection that fails again and again alerts although it keeps answering in between');
        $this->assertSame(0, $a->run()['resolved'], 'the alert is not closed by one good answer while the failures of the window stand');
        // quiet again: the window ends
        $this->h->db->execute('UPDATE security_provider_health SET window_started_at = ?', [gmdate('Y-m-d H:i:s', time() - 86400)]);
        $this->health($this->a, HealthStatus::Ok);
        $this->assertSame(1, $a->run()['resolved']);
    }

    public function testTwoAlerterRunsAtOnceDoNotBothWork(): void
    {
        $this->createOwn($this->a);
        $this->health($this->a, HealthStatus::Down);
        $this->h->db->execute("UPDATE security_provider_health SET failure_streak = 5");
        $other = \RivetCore\Tests\Support\ScratchDb::connect();
        $this->assertNotNull($other);
        $name = 'rivetcore_security_alerter:' . getenv('RIVETCORE_TEST_DB_NAME');
        $this->assertSame(1, (int) $other->query("SELECT GET_LOCK('" . $other->real_escape_string($name) . "', 0) AS l")->fetch_assoc()['l']);
        $a = $this->alerter();
        $this->assertSame(['opened' => 0, 'resolved' => 0, 'failed' => 0], $a->run(), 'another run holds the lock');
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_alert_state'));
        $other->query("SELECT RELEASE_LOCK('" . $other->real_escape_string($name) . "')");
        $this->assertSame(1, $a->run()['opened']);
        $this->assertSame(1, (int) $other->query("SELECT GET_LOCK('" . $other->real_escape_string($name) . "', 0) AS l")->fetch_assoc()['l'], 'a finished run releases the lock');
        $other->close();
    }

    /** @return list<array{status:string,client_id:int,asset_id:?int,severity:string,message:string}> every alert the bridge holds, oldest first */
    private function alerts(): array
    {
        $out = [];
        for ($i = 1; $i <= 200; ++$i) {
            $a = $this->h->bridge->alert($i);
            if ($a !== null) {
                $out[] = $a;
            }
        }

        return $out;
    }
}
