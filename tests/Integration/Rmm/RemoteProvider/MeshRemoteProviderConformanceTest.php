<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm\RemoteProvider;

use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Mesh\MeshCookie;
use RivetCore\Rmm\Remote\Provider\MeshRemoteProvider;
use RivetCore\Rmm\Remote\Provider\RemoteAccessProvider;
use RivetCore\Tests\Support\MockMeshServer;
use RivetCore\Tests\Support\RemoteAccessProviderConformanceCase;
use RivetCore\Tests\Support\RmmHarness;

/** The conformance case against the real Mesh provider, on the scratch database and the MockMeshServer. */
final class MeshRemoteProviderConformanceTest extends RemoteAccessProviderConformanceCase
{
    private RmmHarness $h;
    private MockMeshServer $mesh;
    private int $mapped = 0;
    private int $unmapped = 0;

    protected function setUp(): void
    {
        if (!getenv('RIVETCORE_TEST_DB_NAME') || !str_contains((string) getenv('RIVETCORE_TEST_DB_NAME'), 'scratch')) {
            $this->markTestSkipped('A scratch database (RIVETCORE_TEST_DB_NAME containing "scratch") is required.');
        }
        $this->h = new RmmHarness();
        $this->h->enable();
        $this->mesh = new MockMeshServer();
        $admin = new RmmPrincipal(1, 'Admin');
        $r = $this->h->module->admin()->saveMesh($admin, ['mesh_enabled' => 1, 'mesh_url' => $this->mesh->url(), 'mesh_login_key' => MeshCookie::newLoginKey(), 'mesh_account_template' => 'rv-{user_id}']);
        $this->assertTrue($r->ok, $r->message);
        $tok = $this->h->token($this->h->clientA, 24, 50);
        $this->mapped = $this->device($tok, 'CONF-A', true);
        $this->unmapped = $this->device($tok, 'CONF-B', false);
    }

    protected function tearDown(): void
    {
        RmmHarness::closeAll();
    }

    private function device(string $token, string $name, bool $map): int
    {
        $this->h->asset(['name' => $name, 'serial' => "SER-$name", 'client_id' => $this->h->clientA]);
        [$c, , $j] = $this->h->enroll($token, $this->h::device(['serial' => "SER-$name", 'hostname' => $name]));
        $this->assertSame(201, $c);
        $id = (int) $j['device_id'];
        if ($map) {
            $this->assertTrue($this->h->module->devices()->setMeshNode($id, 'node//' . str_repeat('B', 24) . $id, 1));
        }
        $this->h->checkin($j['device_token']);

        return $id;
    }

    protected function provider(): RemoteAccessProvider
    {
        return new MeshRemoteProvider($this->h->module->mesh(), $this->h->module->meshAgents());
    }

    protected function readyDevice(): array
    {
        return $this->row($this->mapped);
    }

    protected function notReadyDevice(): array
    {
        return $this->row($this->unmapped);
    }

    /** @return array<string,mixed> */
    private function row(int $id): array
    {
        $d = $this->h->module->devices()->find($id);
        $this->assertNotNull($d);

        return $d;
    }

    public function testMeshAnswersMatchTheMeshServiceByteForByte(): void
    {
        $p = $this->provider();
        $svc = $this->h->module->mesh();
        $dev = $this->readyDevice();
        $this->assertSame('mesh', $p->id());
        foreach (['desktop', 'terminal', 'files'] as $view) {
            $a = $p->launch($dev, 'Tess', 18, true, $view);
            $b = $svc->launch($dev, 'Tess', 18, true, $view);
            $this->assertSame(array_keys($b), array_keys($a));
            $this->assertSame(1, preg_match('#^https://|^http://#', $a['url']));
            $this->assertSame(substr($b['url'], 0, (int) strpos($b['url'], '?')), substr($a['url'], 0, (int) strpos($a['url'], '?')));
        }
        $refused = $p->launch($this->notReadyDevice(), 'Tess', 18, true);
        $this->assertSame($svc->launch($this->notReadyDevice(), 'Tess', 18, true), $refused);
        $this->assertSame('unmapped', $refused['code']);
        $c = $svc->consoleCredentials(18, 'Tess', true);
        $r = $p->redeem(18, 'Tess', true);
        $this->assertTrue($r['ok']);
        $this->assertSame($c['account'], $r['technician']);
        $this->assertSame(['server', 'domain', 'cookie', 'userid'], array_keys($r['block']));
        $this->assertSame([$c['server'], $c['domain'], $c['userid']], [$r['block']['server'], $r['block']['domain'], $r['block']['userid']]);
        $this->assertSame(['desktop' => true, 'terminal' => true, 'files' => true, 'audio' => false, 'privacy' => false], $p->capabilities($dev));
        $this->assertSame(['desktop' => false, 'terminal' => false, 'files' => false, 'audio' => false, 'privacy' => false], $p->capabilities($this->notReadyDevice()));
        $this->assertSame('unsupported', $p->end('abc')['code']);
    }
}
