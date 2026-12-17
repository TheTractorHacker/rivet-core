<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security\Config;

use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Crypto\Redactor;
use RivetCore\Rmm\Job\JobService;
use RivetCore\Security\Config\ConfigAgentJobs;

/** The job output redaction masks any bare 64-hex word; the configuration reports are about exactly such a word, so they are the one exception. */
final class ConfigReportRedactionTest extends TestCase
{
    private const HASH = 'f7b31a1adc7752186ce083b5990dbf7badfe784730145fb0505ba8088a054210';

    private function report(): string
    {
        return (string) json_encode(['v' => 1, 'ok' => true, 'file' => 'clamd.conf', 'states' => ['successful'], 'effective_hash' => self::HASH, 'present' => true, 'healthy' => true, 'rolled_back' => false, 'detail' => 'ok']);
    }

    public function testEveryOtherJobStillHasItsHashMasked(): void
    {
        [$text] = JobService::sanitizeOutput($this->report(), 65536);
        $this->assertStringNotContainsString(self::HASH, $text);
        $this->assertSame('', ConfigAgentJobs::parseReport($text)['effective_hash'], 'a masked hash is no hash: the report would never match a revision');
    }

    public function testAConfigReportKeepsItsHashAndEveryOtherRuleStillApplies(): void
    {
        [$text] = JobService::sanitizeOutput($this->report(), 65536, false);
        $r = ConfigAgentJobs::parseReport($text);
        $this->assertSame(self::HASH, $r['effective_hash']);
        $this->assertNotSame($this->report(), Redactor::redact($this->report()), 'the default still masks it');
        $this->assertStringContainsString(self::HASH, Redactor::redact($this->report(), true, false));
        $this->assertStringContainsString('Bearer [REDACTED]', Redactor::redact('Bearer abcdefghijklmnop ' . self::HASH, true, false));
    }
}
