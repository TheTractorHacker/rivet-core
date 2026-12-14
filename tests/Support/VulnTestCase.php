<?php

declare(strict_types=1);

namespace RivetCore\Tests\Support;

use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Software\SoftwareHash;
use RivetCore\Rmm\Vuln\Feed\FeedUrls;
use RivetCore\Rmm\Vuln\VulnService;
use RivetCore\Testing\FixtureVulnFeedFetcher;

/**
 * Base of the vulnerability scanning tests: a harness with an administrator, a technician, a viewer and a technician limited to client B, helpers to enrol a Linux
 * or Windows device and report its software through the real check-in path, and a fixture feed (no network: {@see FixtureVulnFeedFetcher}).
 */
abstract class VulnTestCase extends RmmTestCase
{
    protected RmmPrincipal $admin;
    protected RmmPrincipal $tech;
    protected RmmPrincipal $viewer;
    protected RmmPrincipal $scoped;
    protected FixtureVulnFeedFetcher $feed;
    protected VulnService $svc;
    /** @var array<string,array{0:int,1:string}> name => [device id, device token] */
    protected array $d = [];

    protected function makeHarness(): RmmHarness
    {
        return new RmmHarness(null, null, ['allow_linux' => true], false, null,
            new AllowUsersPolicy([1 => true, 10 => [RmmAbility::DEVICE_VIEW, RmmAbility::SOFTWARE_VIEW, RmmAbility::SOFTWARE_MANAGE], 12 => [RmmAbility::DEVICE_VIEW],
                16 => [RmmAbility::DEVICE_VIEW, RmmAbility::SOFTWARE_VIEW, RmmAbility::SOFTWARE_MANAGE]]));
    }

    protected function setUp(): void
    {
        parent::setUp();
        [$this->admin, $this->tech, $this->viewer, $this->scoped] = [new RmmPrincipal(1, 'Admin'), new RmmPrincipal(10, 'Tech'), new RmmPrincipal(12, 'Viewer'), new RmmPrincipal(16, 'Scoped')];
        $this->h->tenancy->restrictUser(16, [$this->h->clientB]);
        $this->h->enable();
        $this->feed = new FixtureVulnFeedFetcher();
        $this->svc = new VulnService($this->h->module->sql(), $this->h->module->settings(), $this->feed);
    }

    /** @param list<string> $features */
    protected function switchOn(array $features = ['inventory_software', 'vulnerability_scan']): void
    {
        $this->h->module->settings()->update(['features_json' => array_fill_keys($features, true)]);
    }

    protected function device(string $name, int $client, string $os = 'linux', string $osVersion = 'Debian GNU/Linux 12 (bookworm)'): int
    {
        $this->h->asset(['name' => $name, 'serial' => "SER-$name", 'client_id' => $client]);
        [, , $j] = $this->h->enroll($this->h->token($client, 24, 5), $this->h::device(['serial' => "SER-$name", 'hostname' => $name, 'os' => $os, 'os_version' => $osVersion]));
        $this->assertSame('linked', $j['status']);
        $this->d[$name] = [(int) $j['device_id'], (string) $j['device_token']];
        $this->h->q("UPDATE endpoint_agent_devices SET os_version = '" . addslashes($osVersion) . "' WHERE device_id = " . (int) $j['device_id']);

        return (int) $j['device_id'];
    }

    /** @param list<array{0:string,1:string,2:string}|array{0:string,1:string,2:string,3:string}> $list source, name, version[, publisher] */
    protected function report(string $device, array $list): void
    {
        $items = array_map(static fn (array $i): array => ['name' => $i[1], 'version' => $i[2], 'publisher' => $i[3] ?? '', 'source' => $i[0]], $list);
        $hash = SoftwareHash::of(array_map(static fn (array $i): array => ['source' => $i[0], 'name' => $i[1], 'version' => $i[2], 'publisher' => $i[3] ?? ''], $list));
        [$c] = $this->h->checkin($this->d[$device][1], ['capabilities' => ['software_inventory'], 'software' => ['mode' => 'full', 'hash' => $hash, 'count' => count($list), 'truncated' => false, 'items' => $items]]);
        $this->assertSame(200, $c);
        $this->h->clock->advance(5);   // software_at and last_scanned_at differ by whole seconds
    }

    protected function fixtureJson(string $file): string
    {
        return (string) file_get_contents(dirname(__DIR__) . '/Fixtures/vuln/' . $file);
    }

    /** An OSV `all.zip` of the records of a fixture file. */
    protected function osvZip(string $file): string
    {
        $path = (string) tempnam(sys_get_temp_dir(), 'vulnzip');
        $zip = new \ZipArchive();
        $zip->open($path, \ZipArchive::CREATE | \ZipArchive::OVERWRITE);
        foreach (json_decode($this->fixtureJson($file), true, 32, JSON_THROW_ON_ERROR) as $doc) {
            $zip->addFromString($doc['id'] . '.json', (string) json_encode($doc));
        }
        $zip->close();
        $body = (string) file_get_contents($path);
        unlink($path);

        return $body;
    }

    /** Serve the standard fixture feed: Debian 12, Ubuntu 22.04, Rocky 9 archives and the KEV catalogue. */
    protected function serveFeed(string $etagSuffix = 'v1'): void
    {
        $this->feed->serve(FeedUrls::osv('Debian:12'), $this->osvZip('debian12.json'), '"deb-' . $etagSuffix . '"')
            ->serve(FeedUrls::osv('Ubuntu:22.04:LTS'), $this->osvZip('ubuntu2204.json'), '"ubu-' . $etagSuffix . '"')
            ->serve(FeedUrls::osv('Rocky Linux:9'), $this->osvZip('rocky9.json'), '"rky-' . $etagSuffix . '"')
            ->serve(FeedUrls::KEV, $this->fixtureJson('kev.json'), '"kev-' . $etagSuffix . '"');
    }

    protected function q(string $sql): mixed
    {
        return $this->h->one($sql);
    }

    /** @return list<array<string,mixed>> */
    protected function findings(int $device, string $where = '1=1'): array
    {
        return $this->h->rows("SELECT * FROM rmm_vuln_finding WHERE device_id = $device AND $where ORDER BY advisory_id, software_key");
    }
}
