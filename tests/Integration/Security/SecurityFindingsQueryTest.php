<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use RivetCore\Security\FindingStatus;

/** Findings can be listed by kind and by status with paging and a total, so an old malware detection is never hidden behind newer summary rows. */
final class SecurityFindingsQueryTest extends WazuhHardeningTestCase
{
    protected function setUp(): void
    {
        $this->boot();
    }

    private function add(int $client, string $provider, string $ext, string $kind, string $status, string $lastSeen, string $sev = 'high'): void
    {
        $this->h->db->execute('INSERT INTO security_finding (client_id, provider, external_id, device_id, severity, kind, title, ref_url, first_seen, last_seen, status) VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?)', [$client, $provider, $ext, $sev, $kind, "t $ext", '', $lastSeen, $lastSeen, $status]);
    }

    public function testAnOldDetectionIsFoundByKindEvenBehindManyNewerRows(): void
    {
        $this->add($this->a, 'clamav', 'eicar', 'threat', 'open', '2026-12-01 10:00:00', 'critical');
        $this->add($this->a, 'clamav', 'eicar2', 'malware', 'acknowledged', '2026-12-01 09:00:00');
        $this->add($this->a, 'clamav', 'gone', 'threat', 'resolved', '2026-12-01 08:00:00');
        for ($i = 0; $i < 160; ++$i) {
            $this->add($this->a, 'wazuh', "agent:$i:vulnerability", 'vulnerability', 'open', '2026-12-20 10:00:' . sprintf('%02d', $i % 60));
        }
        $this->add($this->b, 'clamav', 'other-client', 'threat', 'open', '2026-12-02 10:00:00');

        // the old call: the newest rows of every kind, as before (and now the total)
        [$s, $j] = $this->call(self::VIEWER, 'GET', ['security_findings'], ['client_id' => (string) $this->a, 'limit' => '150']);
        $this->assertSame(200, $s);
        $this->assertCount(150, $j['items']);
        $this->assertSame(['wazuh'], array_values(array_unique(array_column($j['items'], 'provider'))), 'the newest 150 are all summary rows: the threat is not among them');
        $this->assertSame(163, $j['total']);

        [$s, $j] = $this->call(self::VIEWER, 'GET', ['security_findings'], ['client_id' => (string) $this->a, 'kind' => 'threat,malware', 'status' => 'open,acknowledged']);
        $this->assertSame(200, $s);
        $this->assertSame(['eicar', 'eicar2'], array_map(static fn (array $f): string => substr($f['title'], 2), $j['items']));
        $this->assertSame([2, 100, 0], [$j['total'], $j['limit'], $j['offset']]);

        [, $j] = $this->call(self::VIEWER, 'GET', ['security_findings'], ['client_id' => (string) $this->a, 'kind' => 'threat']);
        $this->assertSame(2, $j['total'], 'the resolved one counts for the kind, not for open');
        [, $j] = $this->call(self::VIEWER, 'GET', ['security_findings'], ['client_id' => (string) $this->a, 'kind' => 'threat', 'status' => 'open']);
        $this->assertSame(1, $j['total']);

        // paging with a total
        [, $p1] = $this->call(self::VIEWER, 'GET', ['security_findings'], ['client_id' => (string) $this->a, 'kind' => 'vulnerability', 'limit' => '100', 'offset' => '0']);
        [, $p2] = $this->call(self::VIEWER, 'GET', ['security_findings'], ['client_id' => (string) $this->a, 'kind' => 'vulnerability', 'limit' => '100', 'offset' => '100']);
        $this->assertSame([160, 160, 100, 60], [$p1['total'], $p2['total'], count($p1['items']), count($p2['items'])]);
        $this->assertSame([], array_intersect(array_column($p1['items'], 'id'), array_column($p2['items'], 'id')));

        // another client's findings are never part of it; bad input is refused
        [, $j] = $this->call(self::VIEWER, 'GET', ['security_findings'], ['client_id' => (string) $this->b, 'kind' => 'threat']);
        $this->assertSame(['t other-client'], array_column($j['items'], 'title'));
        foreach ([['kind' => 'Bad Kind'], ['status' => 'open,nonsense'], ['offset' => '-1'], ['provider' => 'X!']] as $bad) {
            $this->assertSame(422, $this->call(self::VIEWER, 'GET', ['security_findings'], ['client_id' => (string) $this->a] + $bad)[0], json_encode($bad));
        }
    }

    public function testTheStoreMethodHasTheSameFilters(): void
    {
        $this->add($this->a, 'clamav', 'e', 'threat', 'open', '2026-12-01 10:00:00');
        $this->add($this->a, 'wazuh', 'w', 'sca', 'open', '2026-12-02 10:00:00');
        $r = $this->h->module->securityFindings()->page(self::VIEWER, $this->a, ['threat', 'sca'], [FindingStatus::Open], null, null, null, 1, 1);
        $this->assertSame(2, $r['total']);
        $this->assertCount(1, $r['items']);
        $this->assertSame('threat', $r['items'][0]->kind);
    }
}
