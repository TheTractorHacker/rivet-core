<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security\Wazuh;

use PHPUnit\Framework\TestCase;
use RivetCore\Security\Wazuh\CurlWazuhTransport;
use RivetCore\Security\Wazuh\WazuhException;
use RivetCore\Security\Wazuh\WazuhRequest;
use RivetCore\Webhooks\UrlPolicy;

/** #261: the connection's own allowed_networks applies on top of an injected UrlPolicy (no network access: refusals happen before any connect). */
final class ConnectionAllowedNetworksTest extends TestCase
{
    private function policy(array $webhookNets = []): UrlPolicy
    {
        return new UrlPolicy(false, static fn (string $h): array => $h === 'wazuh.lan.test' ? ['10.5.0.9'] : ['93.184.216.34'], $webhookNets);
    }

    public function testListedPrivateNetworkPassesOnlyThroughTheConnectionList(): void
    {
        $base = $this->policy();
        $this->assertNull($base->vet('https://wazuh.lan.test:55000/', false));
        $ext = $base->withAllowedNetworks(['10.5.0.0/16']);
        $this->assertSame(['10.5.0.9'], $ext->vet('https://wazuh.lan.test:55000/', false)['ips'] ?? null);
        $this->assertNull($base->vet('https://wazuh.lan.test:55000/', false), 'the injected policy is not widened');
        $this->assertNull($this->policy()->withAllowedNetworks(['10.9.0.0/16'])->vet('https://wazuh.lan.test/', false), 'not listed');
    }

    public function testNeverAllowedRangesStayRefusedEvenWhenListed(): void
    {
        $p = $this->policy()->withAllowedNetworks(['127.0.0.0/8', '169.254.0.0/16', '::1/128', 'fe80::/10', '0.0.0.0/0']);
        foreach (['https://127.0.0.1/', 'https://169.254.169.254/', 'https://[::1]/', 'https://[fe80::1]/', 'https://[::ffff:169.254.169.254]/', 'https://[::ffff:127.0.0.1]/'] as $url) {
            $this->assertNull($p->vet($url, false), $url);
        }
    }

    public function testEmptyListReturnsTheSamePolicyAndNetworksUnion(): void
    {
        $base = $this->policy(['192.168.0.0/16']);
        $this->assertSame($base, $base->withAllowedNetworks([]));
        $both = $base->withAllowedNetworks(['10.5.0.0/16']);
        $this->assertNotNull($both->vet('https://192.168.1.1/', false));
        $this->assertNotNull($both->vet('https://10.5.1.1/', false));
        $this->assertNull($both->vet('https://172.16.0.1/', false));
    }

    public function testTransportRefusesBeforeConnectingWhenNotListedOrNeverAllowed(): void
    {
        if (!function_exists('curl_init')) {
            $this->markTestSkipped('curl extension needed');
        }
        $t = new CurlWazuhTransport($this->policy());
        foreach ([['https://10.5.0.9:55000/', []], ['https://10.5.0.9:55000/', ['10.9.0.0/16']], ['https://127.0.0.1:55000/', ['127.0.0.0/8']], ['https://169.254.169.254/', ['169.254.0.0/16']], ['http://10.5.0.9/', ['10.5.0.0/16']]] as [$url, $nets]) {
            try {
                $t->send(new WazuhRequest('GET', $url, [], null, null, $nets));
                $this->fail("$url must be refused");
            } catch (WazuhException $e) {
                $this->assertSame(WazuhException::REFUSED, $e->getCode(), $url);
            }
        }
    }

    public function testTransportPassesTheVetForAListedNetwork(): void
    {
        if (!function_exists('curl_init')) {
            $this->markTestSkipped('curl extension needed');
        }
        // a listed network is vetted, so the request gets as far as connecting (nothing listens on this unroutable-in-test address): UNREACHABLE, not REFUSED
        $t = new CurlWazuhTransport(new UrlPolicy(false, static fn (): array => ['10.255.255.1']), 1);
        try {
            $t->send(new WazuhRequest('GET', 'https://wazuh.lan.test:55000/', [], null, null, ['10.255.255.0/24']));
            $this->fail('expected a connection failure');
        } catch (WazuhException $e) {
            $this->assertNotSame(WazuhException::REFUSED, $e->getCode());
        }
    }

    public function testCompanyWideAndPerClientConnectionsUseTheirOwnList(): void
    {
        if (!function_exists('curl_init')) {
            $this->markTestSkipped('curl extension needed');
        }
        $t = new CurlWazuhTransport($this->policy());
        $global = new WazuhRequest('GET', 'https://10.5.0.9/', [], null, null, ['10.5.0.0/16']);
        $client = new WazuhRequest('GET', 'https://10.5.0.9/', [], null, null, ['10.7.0.0/16']);
        try {
            $t->send($client);
            $this->fail('the client list does not cover 10.5/16');
        } catch (WazuhException $e) {
            $this->assertSame(WazuhException::REFUSED, $e->getCode());
        }
        try {
            $t->send($global);
        } catch (WazuhException $e) {
            $this->assertNotSame(WazuhException::REFUSED, $e->getCode(), 'the company-wide list covers it');
        }
    }
}
