<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration;

use PHPUnit\Framework\TestCase;
use RivetCore\Audit\AuditChainBoundary;
use RivetCore\Audit\AuditChainHasher;
use RivetCore\Audit\AuditChainResult;
use RivetCore\Audit\AuditChainVerifier;
use RivetCore\Audit\AuditChainWriter;
use RivetCore\Audit\AuditService;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Migration\MigrationRunner;
use RivetCore\Retention\RetentionService;
use RivetCore\Support\NullRequestContext;
use RivetCore\Tests\Support\FixedClock;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\ScratchDb;

/** Issue #122: the chain start boundary, so an edition with its own sealed history can adopt Core's chain. */
final class AuditChainBoundaryTest extends TestCase
{
    private MysqliDatabase $db;

    protected function setUp(): void
    {
        $m = ScratchDb::connect();
        if ($m === null) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME not set (scratch DB required).');
        }
        $this->db = new MysqliDatabase($m);
        foreach (['audit_events', 'audit_chain_head', 'audit_chain_checkpoint', 'webhook_deliveries', 'integration_jobs', 'rivet_core_migrations'] as $t) {
            $this->db->execute("DROP TABLE IF EXISTS $t");
        }
        (new MigrationRunner($this->db, CoreMigrations::all(), new FixedClock()))->run();
    }

    /** Rows sealed by another scheme: a hash and a prev_hash Core's verifier cannot reproduce. */
    private function sealForeign(int $n): void
    {
        $prev = str_repeat('a', 64);
        for ($i = 1; $i <= $n; $i++) {
            $hash = hash('sha256', "edition-$i");
            $this->db->execute('INSERT INTO audit_events (event_type, action, prev_hash, row_hash) VALUES (?, ?, ?, ?)', ["edition.$i", 'x', $prev, $hash]);
            $prev = $hash;
        }
    }

    private function audit(): AuditService
    {
        return new AuditService($this->db, new NullRequestContext(), null, new AuditChainWriter($this->db));
    }

    private function log(int $n): void
    {
        $a = $this->audit();
        for ($i = 1; $i <= $n; $i++) {
            $a->log('core.event', 1, 'thing', $i, 'create', "core $i");
        }
    }

    private function verify(?array $anchor = null): AuditChainResult
    {
        return (new AuditChainVerifier($this->db, null, 2))->verify($anchor);
    }

    public function testForeignSealedHistoryWithoutABoundaryIsReportedBroken(): void
    {
        $this->sealForeign(3);
        $this->log(2);
        $this->assertSame(AuditChainResult::BROKEN, $this->verify()->status, 'the problem the boundary solves');
    }

    public function testRowsBelowTheBoundaryAreSkippedAndCountedSeparately(): void
    {
        $this->sealForeign(4);
        $this->assertSame(5, AuditChainBoundary::start($this->db));
        $this->log(3);
        $r = $this->verify();
        $this->assertSame(AuditChainResult::OK, $r->status, $r->reason);
        $this->assertSame(3, $r->chained);
        $this->assertSame(4, $r->skippedSealed);
        $this->assertSame(5, $r->chainStartId);
        $this->assertSame(5, $r->firstChainedId);
        $this->assertSame(5, $r->toArray()['chain_start_id']);
        $this->assertSame(4, $r->toArray()['skipped_sealed']);
    }

    public function testBoundaryWithNoCoreRowsYetIsEmptyNotBroken(): void
    {
        $this->sealForeign(2);
        AuditChainBoundary::start($this->db);
        $r = $this->verify();
        $this->assertSame(AuditChainResult::EMPTY, $r->status, $r->reason);
        $this->assertSame(2, $r->skippedSealed);
        $this->assertSame(3, $r->chainStartId);
    }

    public function testWithoutABoundaryResultsKeepTheirOldShape(): void
    {
        $this->log(2);
        $r = $this->verify();
        $this->assertSame(AuditChainResult::OK, $r->status);
        $this->assertNull($r->chainStartId);
        $this->assertSame(0, $r->skippedSealed);
    }

    public function testTamperAboveTheBoundaryIsDetected(): void
    {
        $this->sealForeign(2);
        AuditChainBoundary::start($this->db);
        $this->log(4);
        $this->db->execute("UPDATE audit_events SET summary = 'tampered' WHERE audit_id = 4");
        $id = 4;
        $r = $this->verify();
        $this->assertSame(AuditChainResult::BROKEN, $r->status);
        $this->assertSame($id, $r->firstBrokenId);
    }

    public function testDeletingFromTheStartOfCoreChainIsStillDetected(): void
    {
        $this->sealForeign(2);
        AuditChainBoundary::start($this->db);
        $this->log(3);
        $this->db->execute('DELETE FROM audit_events WHERE audit_id = 3');
        $this->assertSame(AuditChainResult::BROKEN, $this->verify()->status);
    }

    public function testTamperBelowTheBoundaryIsNotCoresToJudge(): void
    {
        $this->sealForeign(2);
        AuditChainBoundary::start($this->db);
        $this->log(2);
        $this->db->execute("UPDATE audit_events SET summary = 'edited' WHERE audit_id = 1");
        $this->assertSame(AuditChainResult::OK, $this->verify()->status, 'the edition verifies its own sealed rows');
    }

    public function testBoundaryCannotBeMovedBackwardsOrForwards(): void
    {
        $this->sealForeign(3);
        $this->assertSame(4, AuditChainBoundary::start($this->db));
        $this->assertSame(4, AuditChainBoundary::start($this->db), 'same value again is a no-op');
        $this->assertSame(4, AuditChainBoundary::start($this->db, 4));
        try {
            AuditChainBoundary::start($this->db, 2);
            $this->fail('moving backwards must be refused');
        } catch (\RuntimeException $e) {
            $this->assertStringContainsString('backwards', $e->getMessage());
        }
        $this->log(1);
        try {
            AuditChainBoundary::start($this->db, 5);
            $this->fail('moving forwards must be refused');
        } catch (\RuntimeException $e) {
            $this->assertStringContainsString('cannot be moved', $e->getMessage());
        }
        $this->assertSame(4, AuditChainBoundary::get($this->db));
    }

    public function testBoundaryCannotBeSetAfterCoreChainStartedOrBeyondTheNextId(): void
    {
        $this->log(2);
        try {
            AuditChainBoundary::start($this->db);
            $this->fail('the chain already started');
        } catch (\RuntimeException $e) {
            $this->assertStringContainsString('already written', $e->getMessage());
        }
        $this->assertNull(AuditChainBoundary::get($this->db));

        $this->setUp();
        $this->sealForeign(2);
        try {
            AuditChainBoundary::start($this->db, 9);
            $this->fail('a boundary above the next id would let new rows escape verification');
        } catch (\RuntimeException $e) {
            $this->assertStringContainsString('between 1 and #3', $e->getMessage());
        }
        try {
            AuditChainBoundary::start($this->db, 2);
            $this->fail('a hashed row at or above the boundary');
        } catch (\RuntimeException $e) {
            $this->assertStringContainsString('already carry a hash', $e->getMessage());
        }
        $this->assertNull(AuditChainBoundary::get($this->db));
    }

    public function testRaisingTheBoundaryBySqlToHideCoreRowsIsDetected(): void
    {
        $this->sealForeign(2);
        AuditChainBoundary::start($this->db);
        $this->log(4);
        $this->db->execute('UPDATE audit_chain_head SET chain_start_id = 5 WHERE id = 1');
        $this->assertSame(AuditChainResult::BROKEN, $this->verify()->status);
    }

    public function testLoweringTheBoundaryBySqlToPullForeignRowsInIsDetected(): void
    {
        $this->sealForeign(2);
        AuditChainBoundary::start($this->db);
        $this->log(2);
        $this->db->execute('UPDATE audit_chain_head SET chain_start_id = 1 WHERE id = 1');
        $this->assertSame(AuditChainResult::BROKEN, $this->verify()->status);
    }

    public function testExternalAnchorInsideAndBelowTheBoundary(): void
    {
        $this->sealForeign(2);
        AuditChainBoundary::start($this->db);
        $this->log(3);
        $head = (new AuditChainVerifier($this->db))->exportHead();
        $this->assertSame(5, $head['id'], 'exportHead ignores sealed rows below the boundary');
        $this->assertSame('verified', $this->verify(['id' => 4, 'hash' => (string) $this->db->fetchOne('SELECT row_hash FROM audit_events WHERE audit_id = 4')['row_hash']])->anchor);
        $this->assertSame('predates_boundary', $this->verify(['id' => 1, 'hash' => hash('sha256', 'edition-1')])->anchor);
    }

    public function testRetentionPruningStillWorksWithABoundary(): void
    {
        $this->sealForeign(2);
        AuditChainBoundary::start($this->db);
        $this->log(5);
        // Prune the two sealed rows and the first Core row, as RetentionService would (oldest first), then record it.
        $this->db->execute('DELETE FROM audit_events WHERE audit_id <= 3');
        \RivetCore\Audit\AuditChainCheckpoints::record($this->db, 3);
        $r = $this->verify();
        $this->assertSame(AuditChainResult::OK, $r->status, $r->reason);
        $this->assertSame(4, $r->chained);
        $this->assertSame(0, $r->skippedSealed);
    }

    public function testMigrationIsIdempotentAndLeavesTheBoundaryNull(): void
    {
        $this->assertNull(AuditChainBoundary::get($this->db));
        (new \RivetCore\Audit\Migration\Migration0059AuditChainStart())->up($this->db);
        $this->assertNull(AuditChainBoundary::get($this->db));
    }
}
