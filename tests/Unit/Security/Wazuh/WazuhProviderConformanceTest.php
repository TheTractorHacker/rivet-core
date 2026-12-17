<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security\Wazuh;

use RivetCore\Security\SecurityProvider;
use RivetCore\Security\Wazuh\WazuhConnection;
use RivetCore\Security\Wazuh\WazuhProvider;
use RivetCore\Testing\FakeWazuhServer;
use RivetCore\Testing\InMemoryWazuhDeviceDirectory;
use RivetCore\Testing\SecurityProviderConformanceTestCase;
use RivetCore\Testing\StaticWazuhConnectionResolver;

final class WazuhProviderConformanceTest extends SecurityProviderConformanceTestCase
{
    protected function provider(): SecurityProvider
    {
        $server = new FakeWazuhServer();
        $server->addAgent('001', 'web01', '10.0.0.5')->addVulnerability('001', 'High');
        $dir = (new InMemoryWazuhDeviceDirectory())->addDevice(1, 7, 'web01');
        $dir->link(1, 7, '001');
        $conn = new WazuhConnection('https://wazuh.example.test:55000', 'wazuh-wui', 'api-pass', 'https://wazuh.example.test:9200', 'admin', 'idx-pass', 'https://dash.example.test');

        return new WazuhProvider(new StaticWazuhConnectionResolver([1 => $conn]), $server, $dir);
    }

    protected function validConfig(): array
    {
        return ['manager_url' => 'https://wazuh.example.test:55000', 'api_user' => 'wazuh-wui', 'api_password' => 'SECRET-MARKER-123', 'indexer_password' => 'SECRET-MARKER-456', 'indexer_url' => 'https://wazuh.example.test:9200', 'indexer_user' => 'admin'];
    }
}
