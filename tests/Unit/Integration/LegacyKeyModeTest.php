<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Integration;

use PHPUnit\Framework\TestCase;
use RivetCore\Integration\IdempotencyRequest;
use RivetCore\Integration\LegacyKeyMode;

final class LegacyKeyModeTest extends TestCase
{
    public function testDecisionMatrix(): void
    {
        $this->assertSame(['authenticate' => true, 'log' => true, 'warn' => false], LegacyKeyMode::Accept->decide());
        $this->assertSame(['authenticate' => true, 'log' => true, 'warn' => true], LegacyKeyMode::AcceptAndWarn->decide());
        $this->assertSame(['authenticate' => false, 'log' => false, 'warn' => false], LegacyKeyMode::Refuse->decide());
    }

    public function testSettingFallsBackToEditionDefault(): void
    {
        $this->assertSame(LegacyKeyMode::Refuse, LegacyKeyMode::fromSetting(null, LegacyKeyMode::Refuse));
        $this->assertSame(LegacyKeyMode::Refuse, LegacyKeyMode::fromSetting('allow-all', LegacyKeyMode::Refuse));
        $this->assertSame(LegacyKeyMode::Accept, LegacyKeyMode::fromSetting('', LegacyKeyMode::Accept));
        $this->assertSame(LegacyKeyMode::AcceptAndWarn, LegacyKeyMode::fromSetting(' Accept_And_Warn ', LegacyKeyMode::Refuse));
    }

    public function testConsumerLineSanitisesAndHasNoKeyInput(): void
    {
        $line = LegacyKeyMode::consumerLine(7, "curl/8\r\nX-Evil: 1", '203.0.113.9; DROP');
        $this->assertStringNotContainsString("\n", $line);
        $this->assertStringContainsString('#7', $line);
        $this->assertStringContainsString('203.0.113.9', $line);
        $this->assertLessThan(300, strlen(LegacyKeyMode::consumerLine(1, str_repeat('a', 5000), '::1')));
        $this->assertSame(['keyId', 'userAgent', 'ip'], array_map(fn($p) => $p->getName(), (new \ReflectionMethod(LegacyKeyMode::class, 'consumerLine'))->getParameters()));
    }

    public function testIdempotencyRequest(): void
    {
        $this->assertTrue(IdempotencyRequest::keyValid('abcdefgh'));
        $this->assertFalse(IdempotencyRequest::keyValid('short'));
        $this->assertFalse(IdempotencyRequest::keyValid('has space in it'));
        $a = IdempotencyRequest::requestHash('POST', '/x', ['b' => 1, 'a' => ['y' => 2, 'x' => 3]]);
        $b = IdempotencyRequest::requestHash('POST', '/x', ['a' => ['x' => 3, 'y' => 2], 'b' => 1]);
        $this->assertSame($a, $b);
        $this->assertNotSame($a, IdempotencyRequest::requestHash('PUT', '/x', ['b' => 1, 'a' => ['y' => 2, 'x' => 3]]));
        $this->assertNotSame(IdempotencyRequest::requestHash('POST', '/x', [1, 2]), IdempotencyRequest::requestHash('POST', '/x', [2, 1]));
    }
}
