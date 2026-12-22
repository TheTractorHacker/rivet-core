<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security\ClamAv;

use PHPUnit\Framework\TestCase;
use RivetCore\Security\ClamAv\ClamAvJobTypes;
use RivetCore\Security\ClamAv\ClamAvProtocol;
use RivetCore\Security\ClamAv\FindingOutcome;
use RivetCore\Security\ClamAv\ScanResult;
use RivetCore\Tests\Unit\Rmm\RmmVectors;

/**
 * The contract with the endpoint agent, in both directions, through two files the Go tests of `endpoint-agent/internal/clamav` also read:
 *  - clamav_agent_reports.json: what the agent really sends (written by its test; a change there fails there until the file is regenerated, and then here if
 *    the server reads it differently);
 *  - clamav_server_params.json: what the server sends (checked here against ClamAvJobTypes, and in Go against the agent's parser).
 */
final class ClamAvAgentContractTest extends TestCase
{
    public function testCapabilitiesAreTheServersNames(): void
    {
        $v = RmmVectors::load('clamav_agent_reports.json');
        $this->assertSame([ClamAvProtocol::CAP_STATUS, ClamAvProtocol::CAP_SCAN, ClamAvProtocol::CAP_QUARANTINE, ClamAvProtocol::CAP_SHA256, ClamAvProtocol::CAP_VERIFIED], $v['capabilities']);
    }

    public function testEveryScanReportIsReadAsTheAgentMeansIt(): void
    {
        $v = RmmVectors::load('clamav_agent_reports.json');
        $this->assertNotEmpty($v['scans']);
        foreach ($v['scans'] as $name => $s) {
            $r = ScanResult::fromReport($s['report']);
            $this->assertInstanceOf(ScanResult::class, $r, $name);
            $e = $s['expect'];
            $paths = static fn (array $list): array => array_column($list, 'path');
            $this->assertSame($e['confirmed'], $paths($r->confirmedFindings()), "$name: confirmed");
            $this->assertSame($e['unproven'], $paths($r->unprovenFindings()), "$name: unproven");
            $this->assertSame($e['unverified'], $paths($r->unverifiedFindings()), "$name: unverified");
            $this->assertSame($e['infected'], $r->infectedFiles, "$name: infected");
            $this->assertSame($e['ambiguous'], $r->findingsAmbiguous, "$name: ambiguous");
            $this->assertSame($e['scanner'], $r->scanner, "$name: scanner");
            $this->assertSame($e['verification'], $r->verification, "$name: verification");
            $this->assertContains($r->verification, array_merge([''], ScanResult::VERIFICATION), $name);
            $this->assertCount(count($s['report']['findings']), $r->findings, "$name: no finding is dropped");
            foreach ($r->findings as $f) {
                $this->assertFalse(isset($f['verified'], $f['unverified']), "$name: both flags");
                if (isset($f['verified'])) {
                    $this->assertMatchesRegularExpression(ClamAvProtocol::SHA256_RE, $f['sha256'] ?? '', "$name: a confirmed finding carries the hash it was bound to");
                }
            }
            $this->assertNotNull($r->startedAt, $name);
            $this->assertNotNull($r->endedAt, $name);
        }
    }

    public function testQuarantineReportsHaveTheFieldsTheServerReads(): void
    {
        $v = RmmVectors::load('clamav_agent_reports.json');
        foreach ($v['quarantine'] as $name => $q) {
            $r = $q['report'];
            $e = $q['expect'];
            $this->assertTrue($r['ok'], $name);
            $this->assertSame('quarantine', $r['action'], $name);
            $item = $r['item'];
            $this->assertMatchesRegularExpression(ClamAvProtocol::ITEM_ID_RE, $item['id'], $name);
            $this->assertSame($e['id'], $item['id']);
            $this->assertSame($e['original_path'], $item['original_path']);
            $this->assertTrue(ClamAvProtocol::isCleanAbsolutePath($item['original_path']), $name);
            $this->assertMatchesRegularExpression(ClamAvProtocol::SHA256_RE, $item['sha256'], $name);
            $this->assertSame($e['sha256'], $item['sha256']);
            $this->assertTrue(is_int($item['size']), $name);
            $this->assertLessThanOrEqual(120, strlen($item['threat']), $name);
            $this->assertSame(0, preg_match('/[\x00-\x1f\x7f]/', $item['threat']), $name);
            // ClamAvService reads `hard_linked` as the number of other names; absent means none
            $this->assertSame($e['hard_linked'], $item['hard_linked'] ?? 0, $name);
        }
    }

    public function testEveryFailureDetailIsKeptByTheServer(): void
    {
        $v = RmmVectors::load('clamav_agent_reports.json');
        $this->assertContains('not_infected', $v['failure_details']);
        $this->assertContains('misplaced_file', $v['failure_details']);
        foreach ($v['failure_details'] as $d) {
            // ClamAvService::applyActionFailure keeps the agent's detail only when it matches this; anything else becomes `unrecognised`
            $this->assertMatchesRegularExpression('/^[a-z0-9_]{1,40}$/D', $d);
        }
    }

    /**
     * A 0.9.3 agent adds things an rc.91 server must cope with: the failure codes of a refused or unfinished restore are plain `[a-z0-9_]` codes shown as
     * "the device reported ...", never an unreadable answer; a list item may carry `state`, a delete may carry `note`: neither is read, the fields the server
     * reads (`ok`, `action`, `item.id` ...) are the same.
     */
    public function testNewAgentReportsAreShownAsNormalFailuresOrIgnored(): void
    {
        $v = RmmVectors::load('clamav_agent_reports.json');
        foreach (['permissions_not_restored', 'restore_incomplete', 'parent_missing', 'quarantine_tampered'] as $code) {
            $this->assertContains($code, $v['failure_details']);
            $sentence = FindingOutcome::describe(FindingOutcome::RESTORE_FAILED, $code, null);
            $this->assertStringStartsWith('The file was not restored', $sentence);
            $this->assertStringNotContainsString('could not be read', FindingOutcome::reasonText($code));
        }
        $this->assertStringContainsString('"restore_incomplete"', FindingOutcome::reasonText('restore_incomplete'));
        foreach ($v['quarantine_extra'] as $name => $r) {
            $this->assertTrue($r['ok'], $name);
            $this->assertIsString($r['action'], $name);
            $items = $r['items'] ?? [$r['item']];
            foreach ($items as $item) {
                $this->assertMatchesRegularExpression(ClamAvProtocol::ITEM_ID_RE, $item['id'], $name);
                $this->assertMatchesRegularExpression(ClamAvProtocol::SHA256_RE, $item['sha256'], $name);
                $this->assertTrue(ClamAvProtocol::isCleanAbsolutePath($item['original_path']), $name);
                $this->assertMatchesRegularExpression('/^[a-z_]{1,30}$/D', $item['state'], $name);   // an unread field, plain text
            }
        }
        $this->assertSame('delete', $v['quarantine_extra']['delete_record_only']['action']);
        $this->assertLessThanOrEqual(200, strlen($v['quarantine_extra']['delete_record_only']['note']));
    }

    public function testTheServerBuildsWhatTheAgentAccepts(): void
    {
        $v = RmmVectors::load('clamav_server_params.json');
        foreach ($v['scan']['accepted'] as $p) {
            [$out, $err] = ClamAvJobTypes::scan($p);
            $this->assertNull($err, json_encode($p));
            $this->assertSame($p['paths'], $out['paths']);
        }
        foreach ($v['scan']['refused'] as $p) {
            [, $err] = ClamAvJobTypes::scan($p);
            $this->assertNotNull($err, 'the server accepts ' . json_encode($p) . ' but the agent refuses it');
        }
        foreach ($v['quarantine']['accepted'] as $p) {
            [$out, $err] = ClamAvJobTypes::quarantine($p);
            $this->assertNull($err, json_encode($p));
            $this->assertSame($p, $out);
        }
        foreach ($v['quarantine']['refused'] as $p) {
            [, $err] = ClamAvJobTypes::quarantine($p);
            $this->assertNotNull($err, 'the server accepts ' . json_encode($p) . ' but the agent refuses it');
        }
    }
}
