<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm\RemoteProvider;

use RivetCore\Rmm\Remote\Provider\RemoteProviderResolver;
use RivetCore\Tests\Support\ConsoleTestCase;

/** The seam wired into the module: default Mesh with no change, the redeem `provider` field, and fail-closed on an unknown or switched-off provider. */
final class RemoteProviderSeamTest extends ConsoleTestCase
{
    private function setProvider(int $client, ?string $provider): void
    {
        $this->assertTrue($this->h->module->remoteProviderStore()->setClientProvider($client, $provider, 1));
    }

    private function actions(): array
    {
        return array_column($this->h->audit->records(), 'action');
    }

    public function testRedeemNamesTheMeshProviderAndKeepsTheMeshBlock(): void
    {
        [$code] = $this->launch($this->tech, $this->devA);
        $b = $this->json($this->redeemCode($code));
        $this->assertSame('mesh', $b['provider']);
        $this->assertSame(['server', 'domain', 'cookie', 'userid'], array_keys($b['mesh']));
        $this->assertSame(['ok', 'session_id', 'node', 'kind', 'technician', 'mesh', 'provider', 'notice', 'expires_in', 'report', 'bg_authorization'], array_keys($b));
    }

    public function testMeshStoredExplicitlyBehavesLikeNoChoiceWithTheSwitchOff(): void
    {
        $this->setProvider($this->h->clientA, 'mesh');
        $this->assertSame('mesh', $this->h->module->remoteProviders()->configuredId($this->h->clientA));
        $r = $this->h->module->technician()->launchRemote($this->tech, $this->devA);
        $this->assertTrue($r->ok, $r->message);
        $this->assertNotContains('Remote Provider Denied', $this->actions());
    }

    public function testUnknownProviderRefusesLaunchWithAnAuditRowAndMintsNothing(): void
    {
        $this->setProvider($this->h->clientA, 'ghost');
        foreach ([false, true] as $console) {
            $r = $this->h->module->technician()->launchRemote($this->tech, $this->devA, false, '198.51.100.7', 'UA', 'desktop', $console);
            $this->assertFalse($r->ok);
            $this->assertSame(409, $r->http);
            $this->assertSame('provider_unavailable', $r->code);
        }
        $this->assertSame(2, count(array_keys($this->actions(), 'Remote Provider Denied', true)));
        $this->assertNotContains('Remote Session', $this->actions());
        $this->assertSame(0, (int) $this->h->one('SELECT COUNT(*) FROM rmm_console_codes'));
        // the other client is untouched
        $this->assertTrue($this->h->module->technician()->launchRemote($this->tech, $this->devB)->ok);
    }

    public function testRegisteredNonMeshProviderIsRefusedWhileTheSwitchIsOffAndUsedWhenOn(): void
    {
        $fake = new \RivetCore\Tests\Support\FakeRemoteProvider('fake');
        $this->h->module->remoteProviders()->registry()->register($fake);
        $this->setProvider($this->h->clientA, 'fake');
        $r = $this->h->module->technician()->launchRemote($this->tech, $this->devA);
        $this->assertSame('provider_unavailable', $r->code);
        $this->assertSame([], $fake->calls);
        $this->assertContains('Remote Provider Denied', $this->actions());

        $u = $this->h->module->remoteActions()->updateSettings($this->admin, ['features' => ['remote_tools' => true, 'remote_console' => true, RemoteProviderResolver::FEATURE => true]]);
        $this->assertTrue($u->ok, $u->message);
        $this->assertTrue($this->h->module->settings()->featureOn(RemoteProviderResolver::FEATURE));
        $r = $this->h->module->technician()->launchRemote($this->tech, $this->devA);
        $this->assertSame(['launch'], $fake->calls, 'the fake provider launched, not Mesh');
        $this->assertSame('unmapped', $r->code, 'the fake says device ids other than 1 are not ready');

        $r = $this->h->module->technician()->launchRemote($this->tech, $this->devA, false, '198.51.100.7', 'UA', 'desktop', true);
        $this->assertSame('unsupported', $r->code, 'no console link for a non-Mesh provider');
    }

    public function testRedeemFailsClosedWhenTheProviderBecameUnavailableAfterTheLaunch(): void
    {
        [$code] = $this->launch($this->tech, $this->devA);
        $this->setProvider($this->h->clientA, 'ghost');
        $r = $this->redeemCode($code);
        $this->assertSame(409, $r->status);
        $b = $this->json($r);
        $this->assertSame('provider_unavailable', $b['error']);
        $this->assertArrayNotHasKey('mesh', $b);
        $this->assertContains('Remote Provider Denied', $this->actions());
        $this->assertSame(0, (int) $this->h->one('SELECT COUNT(*) FROM rmm_console_sessions'), 'no session row, no cookie');
    }

    public function testSettingServiceNeedsAdminAKnownProviderAndTheSwitch(): void
    {
        $svc = $this->h->module->remoteProviderSettings();
        $this->assertSame(403, $svc->setClientProvider($this->tech, $this->h->clientA, 'mesh')->http);
        $this->assertSame(422, $svc->setClientProvider($this->admin, $this->h->clientA, 'ghost')->http);
        $this->assertSame(422, $svc->setClientProvider($this->admin, 0, 'mesh')->http);
        $this->h->module->remoteProviders()->registry()->register(new \RivetCore\Tests\Support\FakeRemoteProvider('fake'));
        $this->assertSame(409, $svc->setClientProvider($this->admin, $this->h->clientA, 'fake')->http);
        $this->assertNull($this->h->module->remoteProviderStore()->clientProvider($this->h->clientA));
        $r = $svc->setClientProvider($this->admin, $this->h->clientA, 'mesh');
        $this->assertTrue($r->ok, $r->message);
        $this->assertSame('mesh', $this->h->module->remoteProviderStore()->clientProvider($this->h->clientA));
        $this->assertTrue($svc->setClientProvider($this->admin, $this->h->clientA, null)->ok);
        $this->assertNull($this->h->module->remoteProviderStore()->clientProvider($this->h->clientA));
        $this->assertContains('Remote Provider Changed', $this->actions());
        $this->assertContains('Remote Provider Denied', $this->actions());
    }
}
