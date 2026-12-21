<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security;

use PHPUnit\Framework\TestCase;
use RivetCore\Security\Wazuh\WazuhSyncStateStore;

final class WazuhSyncStateStoreTest extends TestCase
{
    public function testAddressesUserInfoTokensAndBodiesAreRemoved(): void
    {
        $m = WazuhSyncStateStore::safeMessage("Failed at https://admin" . ':hunter2@wazuh.internal:55000/x?token=abc' . "\nBearer eyJhbGciOiJFUzUxMiJ9." . str_repeat('A', 50) . ' mail me@example.test ftp://u' . ':p@h/f');
        foreach (['hunter2', 'admin', 'wazuh.internal', 'eyJ', 'me@example', 'ftp://', 'u:p'] as $bad) {
            $this->assertStringNotContainsString($bad, $m, $bad);
        }
        $this->assertStringNotContainsString("\n", $m);
    }

    public function testAPlainSafeSentenceIsKeptAndTheLengthIsCapped(): void
    {
        $this->assertSame('The manager refused the credentials.', WazuhSyncStateStore::safeMessage('The manager refused the credentials.'));
        $this->assertSame('The manager answered HTTP 502.', WazuhSyncStateStore::safeMessage("The manager answered   HTTP\t502.  "));
        $this->assertLessThanOrEqual(WazuhSyncStateStore::MAX_ERROR_LENGTH, mb_strlen(WazuhSyncStateStore::safeMessage(str_repeat('word ', 200))));
        $this->assertSame('The Wazuh sync failed.', WazuhSyncStateStore::safeMessage('   '));
        $this->assertSame('Wazuh 5.0 is supported.', WazuhSyncStateStore::safeMessage('Wazuh 5.0 is supported. 3 of 9 agents active.'));
    }
}
