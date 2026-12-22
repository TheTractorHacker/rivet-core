<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security\Config;

use PHPUnit\Framework\TestCase;
use RivetCore\Security\ClamAv\ClamAvConfig;
use RivetCore\Security\Config\ConfigAgentJobs;
use RivetCore\Tests\Unit\Rmm\RmmVectors;

/**
 * The contract of `sec_config_apply` and `sec_config_hash` with the endpoint agent, both ways, through two files the Go tests of
 * `endpoint-agent/internal/secconfig` also read: securitycfg_server_params.json (what the server builds) and securitycfg_agent_reports.json (what the agent reports).
 */
final class ConfigAgentContractTest extends TestCase
{
    public function testTheServerBuildsExactlyTheParametersTheAgentIsTestedWith(): void
    {
        $v = RmmVectors::load('securitycfg_server_params.json');
        foreach ($v['apply'] as $i => $a) {
            $p = $a['params'];
            $built = ConfigAgentJobs::applyParams($p['provider'], $p['file'], $p['os'], $p['revision'], $a['body']);
            $this->assertSame($p, $built, "apply $i");
            [, $err] = ConfigAgentJobs::apply($p);
            $this->assertNull($err);
        }
        // the first body is what the server renders from this configuration (so the file also tracks the renderer)
        $one = ClamAvConfig::render('clamd', ['clamd.MaxThreads' => 4, 'clamd.LogTime' => true, 'clamd.ExcludePath' => ['^/proc', '^/sys'], 'clamd.LogFile' => '/var/log/clamav/clamd.log'], 'linux');
        $this->assertSame($one, $v['apply'][0]['body']);
        foreach ($v['hash'] as $p) {
            $this->assertSame($p, ConfigAgentJobs::hashParams($p['provider'], $p['file'], $p['os']));
        }
        foreach ($v['refused_apply'] as $r) {
            $m = $v['apply'][0]['params'];
            foreach ($r['set'] ?? [] as $k => $val) {
                $m[$k] = $val;
            }
            foreach ($r['drop'] ?? [] as $k) {
                unset($m[$k]);
            }
            [, $err] = ConfigAgentJobs::apply($m);
            $this->assertNotNull($err, $r['mutation'] . ': the server accepts what the agent refuses');
        }
    }

    public function testEveryAgentReportIsReadAsItIsMeant(): void
    {
        $v = RmmVectors::load('securitycfg_agent_reports.json');
        $this->assertSame([ConfigAgentJobs::CAP_APPLY, ConfigAgentJobs::CAP_HASH], $v['capabilities']);
        $this->assertSame(ConfigAgentJobs::STATES, $v['states']);
        foreach ($v['details'] as $d) {
            $this->assertMatchesRegularExpression('/^[a-z0-9_]{1,40}$/D', $d);
        }
        $r = [];
        foreach ($v['reports'] as $name => $raw) {
            $r[$name] = ConfigAgentJobs::parseReport(json_encode($raw, JSON_THROW_ON_ERROR));
        }
        $this->assertTrue($r['apply_successful']['ok']);
        $this->assertSame('successful', end($r['apply_successful']['states']));
        $this->assertTrue($r['apply_successful']['healthy']);
        $this->assertSame($v['reports']['apply_successful']['effective_hash'], $r['apply_successful']['effective_hash']);
        $this->assertFalse($r['apply_rolled_back']['ok']);
        $this->assertTrue($r['apply_rolled_back']['rolled_back']);
        $this->assertSame($v['reports']['apply_rolled_back']['restored_hash'], $r['apply_rolled_back']['restored_hash']);
        $this->assertSame($v['reports']['apply_rolled_back']['detail'], $r['apply_rolled_back']['detail']);
        $this->assertSame(['downloading', 'validating', 'failed'], $r['apply_invalid']['states']);
        $this->assertSame('freshclam.conf', $r['apply_invalid']['file']);
        $this->assertTrue($r['hash_present']['present']);
        $this->assertFalse($r['hash_absent']['present']);
        $this->assertTrue($r['hash_absent']['ok'], 'an absent file is an answer');
        // an absent file reports the hash of nothing, so it never equals a revision's hash
        $base = $v['reports']['apply_successful']['effective_hash'];
        $this->assertSame($base, ConfigAgentJobs::effectiveHash([$r['apply_successful']], $base));
        $this->assertSame(ConfigAgentJobs::ABSENT_HASH, ConfigAgentJobs::effectiveHash([$r['hash_absent']], $base));
        foreach ($r as $name => $one) {
            $this->assertContains($one['file'], ['clamd.conf', 'freshclam.conf'], $name);
        }
    }
}
