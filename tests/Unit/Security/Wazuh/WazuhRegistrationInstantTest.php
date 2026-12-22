<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security\Wazuh;

use PHPUnit\Framework\TestCase;
use RivetCore\Security\Wazuh\WazuhAgent;
use RivetCore\Security\Wazuh\WazuhLinkStore;

/** `dateAdd` is a moment, not text: Wazuh 4.9 writes `+00:00`, the 5.0.0 API specification shows `Z`; both must be the same moment. */
final class WazuhRegistrationInstantTest extends TestCase
{
    public function testZPlusZeroAndFractionsAreTheSameMoment(): void
    {
        $z = WazuhLinkStore::instant('2026-01-01T00:00:00Z');
        $this->assertNotNull($z);
        $this->assertSame($z, WazuhLinkStore::instant('2026-01-01T00:00:00+00:00'));
        $this->assertSame($z, WazuhLinkStore::instant('2026-01-01T00:00:00.000Z'));
        $this->assertSame($z, WazuhLinkStore::instant('2026-01-01T02:00:00+02:00'));
        $this->assertNotSame($z, WazuhLinkStore::instant('2026-01-01T00:00:01Z'));
        $this->assertNull(WazuhLinkStore::instant('not a date'));
    }

    public function testTheIdentityOfAnAgentDiffersOnlyWhenTheMomentOrTheNameDoes(): void
    {
        $agent = static fn (string $name, string $at): WazuhAgent => new WazuhAgent('001', $name, null, null, 'active', null, [], null, null, null, $at);
        $this->assertFalse(WazuhLinkStore::identityDiffers('web01', '2026-01-01T00:00:00+00:00', $agent('web01', '2026-01-01T00:00:00Z')));
        $this->assertFalse(WazuhLinkStore::identityDiffers('web01', '2026-01-01T00:00:00Z', $agent('WEB01.', '2026-01-01T00:00:00+00:00')));
        $this->assertTrue(WazuhLinkStore::identityDiffers('web01', '2026-01-01T00:00:00Z', $agent('web01', '2026-12-20T00:00:00Z')));
    }
}
