<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security;

use RivetCore\Security\SecurityProvider;
use RivetCore\Testing\InMemorySecurityProvider;
use RivetCore\Testing\SecurityProviderConformanceTestCase;

final class InMemorySecurityProviderConformanceTest extends SecurityProviderConformanceTestCase
{
    protected function provider(): SecurityProvider
    {
        return new InMemorySecurityProvider();
    }

    protected function validConfig(): array
    {
        return ['endpoint' => 'https://example.invalid', 'api_key' => 'SECRET-MARKER-123'];
    }
}
