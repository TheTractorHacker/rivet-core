<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Reporting;

use PHPUnit\Framework\TestCase;
use RivetCore\Audit\AuditService;
use RivetCore\Contracts\ClockInterface;
use RivetCore\Contracts\RequestContextInterface;
use RivetCore\Database\DatabaseInterface;
use RivetCore\Reporting\Feed\ReportingFeed;
use RivetCore\Reporting\Feed\ReportingFeedApi;
use RivetCore\Reporting\Feed\ReportingTokens;
use RivetCore\Reporting\ReportingCatalog;
use RivetCore\Rmm\Http\ApiError;
use RivetCore\Rmm\Http\RmmRequest;
use RivetCore\Rmm\Store\Postgres\PostgresConnectionInterface;
use RivetCore\Tests\Support\ReportingSeed;
use RivetCore\Tests\Support\ReportingTestDb;

/**
 * The reporting feed on a real MariaDB / MySQL (#91 phase 3): tokens, the tenant matrix over every client-scoped view, keyset paging, the hot-view window,
 * the HTTP handler (TLS, method, rate limit, CSV, ETag, discovery, usage, audit) and the PostgreSQL scoping path (simulated over the same database).
 * Skipped without RIVETCORE_TEST_DB_*.
 */
final class ReportingFeedTest extends TestCase
{
    private DatabaseInterface $db;
    private ReportingTokens $tokens;
    private ReportingFeed $feed;
    private ReportingClock $clock;

    protected function setUp(): void
    {
        $t = ReportingTestDb::get();
        if ($t === null) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME not set, or the account cannot create the private reporting database.');
        }
        $this->db = $t['db'];
        $this->db->execute('DELETE FROM rmm_reporting_tokens');
        $this->db->execute('DELETE FROM rmm_reporting_token_usage');
        $this->db->execute("DELETE FROM audit_events WHERE event_type LIKE 'reporting.%'");
        $this->clock = new ReportingClock();
        $this->tokens = new ReportingTokens($this->db, $this->clock, new AuditService($this->db, new ReportingNoRequest()));
        $this->feed = new ReportingFeed($this->db, $this->clock, null, $this->statementTimeout());
    }

    protected function tearDown(): void
    {
        // the other reporting tests share this database and count audit rows and tokens
        $this->db->execute('DELETE FROM rmm_reporting_tokens');
        $this->db->execute('DELETE FROM rmm_reporting_token_usage');
        $this->db->execute("DELETE FROM audit_events WHERE event_type LIKE 'reporting.%'");
    }

    private function exp(): \DateTimeImmutable
    {
        return $this->clock->now()->modify('+30 days');
    }

    private function principal(?array $clients, ?array $views = null): \RivetCore\Reporting\Feed\ReportingPrincipal
    {
        $c = $this->tokens->create('t', $clients, $views, $this->exp(), 1);

        return $this->tokens->authenticate('Bearer ' . $c['token']);
    }

    private function code(callable $f): string
    {
        try {
            $f();
        } catch (ApiError $e) {
            return $e->http . ' ' . $e->errCode;
        }

        return 'no error';
    }

    // ------------------------------------------------------------------ tokens

    /** MariaDB and MySQL spell the per-statement limit differently; use the one the scratch server understands. */
    private function statementTimeout(): \Closure
    {
        $version = (string) ($this->db->fetchAll('SELECT VERSION() AS v')[0]['v'] ?? '');
        return stripos($version, 'mariadb') !== false ? ReportingFeed::mariadbTimeout(20) : ReportingFeed::mysqlTimeout(20);
    }

    public function testTheSecretIsShownOnceAndOnlyItsDigestIsStored(): void
    {
        $c = $this->tokens->create('Power BI', [7], null, $this->exp(), 5);
        $this->assertMatchesRegularExpression('/^rvrt_[0-9a-f]{12}_[0-9a-f]{64}$/D', $c['token']);
        $secret = substr($c['token'], -64);
        foreach ($this->db->fetchAll('SELECT * FROM rmm_reporting_tokens') as $row) {
            $this->assertStringNotContainsString($secret, json_encode($row));
        }
        $this->assertSame(hash('sha256', $secret), $this->db->fetchOne('SELECT token_digest d FROM rmm_reporting_tokens')['d']);
        $this->assertStringNotContainsString($secret, json_encode($this->db->fetchAll('SELECT * FROM audit_events')));
        $this->assertStringNotContainsString($secret, json_encode($this->tokens->list()));
        $this->assertSame(1, (int) $this->db->fetchOne("SELECT COUNT(*) c FROM audit_events WHERE event_type = 'reporting.token.created'")['c']);
    }

    public function testBadAndWrongTokensAreOneGenericFailure(): void
    {
        $c = $this->tokens->create('x', [7], null, $this->exp(), 1);
        $sel = substr($c['token'], 5, 12);
        foreach ([null, '', 'Bearer', 'Bearer nope', 'Bearer ' . $c['token'] . 'x', 'Bearer rvrt_' . $sel . '_' . str_repeat('0', 64), 'Bearer rvrt_' . str_repeat('1', 12) . '_' . str_repeat('0', 64), strtoupper($c['token'])] as $h) {
            $this->assertSame('401 invalid_token', $this->code(fn () => $this->tokens->authenticate($h)), (string) $h);
        }
        $this->tokens->authenticate('Bearer ' . $c['token']);
    }

    public function testRevokedExpiredAndRotatedTokens(): void
    {
        $a = $this->tokens->create('a', [7], null, $this->exp(), 1);
        $this->tokens->revoke($a['token_id'], 1);
        $this->assertSame('401 revoked', $this->code(fn () => $this->tokens->authenticate('Bearer ' . $a['token'])));

        $b = $this->tokens->create('b', [7], null, $this->clock->now()->modify('+2 hours'), 1);
        $this->clock->advance(3 * 3600);
        $this->assertSame('401 expired', $this->code(fn () => $this->tokens->authenticate('Bearer ' . $b['token'])));
        $this->clock->advance(-3 * 3600);

        $r = $this->tokens->create('r', [7], null, $this->exp(), 1);
        $new = $this->tokens->rotate($r['token_id'], 1);
        $this->assertSame('401 invalid_token', $this->code(fn () => $this->tokens->authenticate('Bearer ' . $r['token'])), 'the old secret stops working at once');
        $this->assertSame([7], $this->tokens->authenticate('Bearer ' . $new['token'])->clients);
        $this->expectException(\InvalidArgumentException::class);
        $this->tokens->rotate($a['token_id'], 1);
    }

    public function testATokenCannotBeWiderThanItsCreatorOrLiveTooLong(): void
    {
        foreach ([[null, [7]], [[7, 9], [7]], [[8], [7]]] as [$clients, $creator]) {
            try {
                $this->tokens->create('w', $clients, null, $this->exp(), 1, $creator);
                $this->fail('a wider scope must be refused');
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        $this->assertNotEmpty($this->tokens->create('ok', [7], null, $this->exp(), 1, [7, 9]));
        foreach ([$this->clock->now()->modify('-1 day'), $this->clock->now()->modify('+400 days')] as $bad) {
            try {
                $this->tokens->create('t', [7], null, $bad, 1);
                $this->fail('bad expiry');
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        $this->expectException(\InvalidArgumentException::class);
        $this->tokens->create('empty', [], null, $this->exp(), 1);
    }

    public function testAClientScopedTokenNeverGetsTheUnscopedAuditView(): void
    {
        try {
            $this->tokens->create('a', [7], ['rpt_audit_events'], $this->exp(), 1);
            $this->fail('refused');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
        $p = $this->principal([7]);
        $this->assertNotContains('rpt_audit_events', $p->views);
        $this->assertContains('rpt_devices', $p->views);
        $this->assertSame('403 forbidden', $this->code(fn () => $this->feed->page($p, 'rpt_audit_events', [])));
        // even a hand-edited row (views list naming audit) cannot widen a client-scoped token
        $this->db->execute('UPDATE rmm_reporting_tokens SET scope_views = ? WHERE token_id = ?', [json_encode(['rpt_audit_events', 'rpt_devices']), $p->tokenId]);
        $c = $this->tokens->create('b', [7], null, $this->exp(), 1);
        $this->db->execute('UPDATE rmm_reporting_tokens SET scope_views = ? WHERE token_id = ?', [json_encode(['rpt_audit_events', 'rpt_devices']), $c['token_id']]);
        $this->assertSame(['rpt_devices'], $this->tokens->authenticate('Bearer ' . $c['token'])->views);
        $all = $this->principal(null);
        $this->assertContains('rpt_audit_events', $all->views);
        $this->assertGreaterThan(0, $this->feed->page($all, 'rpt_audit_events', [])['row_count']);
    }

    public function testClientIdOnAViewWithoutOneIs422NotA503(): void
    {
        $all = $this->principal(null);
        $this->assertSame('422 invalid', $this->code(fn () => $this->feed->page($all, 'rpt_audit_events', ['client_id' => '7'])));
        $this->assertSame('422 invalid', $this->code(fn () => $this->feed->page($all, 'rpt_audit_events', ['client_id' => '7', 'limit' => '1'])));
        $this->assertGreaterThan(0, $this->feed->page($all, 'rpt_audit_events', [])['row_count']);
    }

    public function testEveryKeysetSortColumnIsNotNullSoTheCursorCannotSkipRows(): void
    {
        $schema = (string) $this->db->fetchOne('SELECT DATABASE() d')['d'];
        $ref = new \ReflectionClassConstant(ReportingFeed::class, 'SORT_KEYS');
        foreach ($ref->getValue() as $view => $cols) {
            foreach ($cols as $c) {
                $row = $this->db->fetchOne('SELECT IS_NULLABLE n FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ?', [$schema, $view, $c]);
                if ($row === null) {
                    continue;   // a sort column the MariaDB view does not carry (PostgreSQL-only shape)
                }
                $this->assertSame('NO', $row['n'], "$view.$c is nullable: a NULL key would be written to the cursor as an empty string");
            }
        }
    }

    public function testOneRowPagesWalkEmptyStringInstanceRows(): void
    {
        $p = $this->principal([7]);
        $full = $this->feed->page($p, 'rpt_device_health_hourly', ['limit' => '1000'])['rows'];
        $this->assertContains('', array_column($full, 'instance'));
        $seen = [];
        $cursor = null;
        $n = 0;
        do {
            $r = $this->feed->page($p, 'rpt_device_health_hourly', ['limit' => '1'] + ($cursor === null ? [] : ['cursor' => $cursor]));
            array_push($seen, ...$r['rows']);
            $cursor = $r['next_cursor'];
        } while ($cursor !== null && $n++ < 100);
        $this->assertSame($full, $seen);
    }

    public function testAClientScopedActorCannotRotateOrRevokeATokenReachingOtherClients(): void
    {
        $wide = $this->tokens->create('w', null, null, $this->exp(), 1);
        $both = $this->tokens->create('b', [7, 9], null, $this->exp(), 1);
        $mine = $this->tokens->create('m', [7], null, $this->exp(), 1);
        foreach ([$wide, $both] as $t) {
            foreach (['rotate', 'revoke'] as $op) {
                try {
                    $this->tokens->$op($t['token_id'], 2, [7]);
                    $this->fail("$op must be refused");
                } catch (\InvalidArgumentException) {
                    $this->addToAssertionCount(1);
                }
            }
            $this->tokens->authenticate('Bearer ' . $t['token']);   // still valid: nothing changed
        }
        $new = $this->tokens->rotate($mine['token_id'], 2, [7]);
        $this->assertSame([7], $this->tokens->authenticate('Bearer ' . $new['token'])->clients);
        $this->assertTrue($this->tokens->revoke($mine['token_id'], 2, [7, 9]));
        $this->assertSame('401 revoked', $this->code(fn () => $this->tokens->authenticate('Bearer ' . $new['token'])));
    }

    public function testACorruptScopeReadsNothing(): void
    {
        $c = $this->tokens->create('c', [7], null, $this->exp(), 1);
        $this->db->execute('UPDATE rmm_reporting_tokens SET scope_clients = ? WHERE token_id = ?', ['not json', $c['token_id']]);
        $p = $this->tokens->authenticate('Bearer ' . $c['token']);
        $this->assertSame([], $p->clients);
        $this->assertSame('403 forbidden', $this->code(fn () => $this->feed->page($p, 'rpt_devices', [])));
    }

    // ------------------------------------------------------------------ the tenant matrix

    public function testEveryClientScopedViewReturnsOnlyTheTokensClientAndTheFrozenColumns(): void
    {
        $p7 = $this->principal([7]);
        $p9 = $this->principal([9]);
        $all = $this->principal(null);
        foreach (ReportingCatalog::views() as $v) {
            if (!$v->clientScoped) {
                continue;
            }
            [$e7, $e9] = ReportingSeed::EXPECTED_MARIADB[$v->name];
            $r7 = $this->feed->page($p7, $v->name, ['limit' => '10000']);
            $r9 = $this->feed->page($p9, $v->name, ['limit' => '10000']);
            $this->assertSame($v->columnNames(), $r7['columns'], $v->name);
            $this->assertCount($e7, $r7['rows'], $v->name . ' client 7');
            $this->assertCount($e9, $r9['rows'], $v->name . ' client 9');
            foreach ($r7['rows'] as $row) {
                $this->assertSame($v->columnNames(), array_keys($row));
                $this->assertSame(7, $row['client_id'], $v->name);
            }
            foreach ($r9['rows'] as $row) {
                $this->assertSame(9, $row['client_id'], $v->name);
            }
            // the "all clients" token narrowed by the request gives the same rows as the client token
            // (an open episode's duration_s is measured to "now", so two queries a second apart may differ by a second or two: compare it with a tolerance)
            $viaAll = $this->feed->page($all, $v->name, ['limit' => '10000', 'client_id' => '7'])['rows'];
            $this->assertCount(count($r7['rows']), $viaAll, $v->name);
            foreach ($r7['rows'] as $i => $row) {
                if (isset($row['duration_s'], $viaAll[$i]['duration_s'])) {
                    $this->assertEqualsWithDelta($row['duration_s'], $viaAll[$i]['duration_s'], 5, $v->name . ' duration_s');
                    $row['duration_s'] = $viaAll[$i]['duration_s'];
                }
                $this->assertSame($row, $viaAll[$i], $v->name);
            }
            // a forged client_id on a client token is refused, never silently widened
            $this->assertSame('403 forbidden', $this->code(fn () => $this->feed->page($p7, $v->name, ['client_id' => '9'])), $v->name);
            $this->assertSame('403 forbidden', $this->code(fn () => $this->feed->page($p7, $v->name, ['client_id' => '7,9'])), $v->name);
            // ... and a device of another client is not reachable through the device filter
            $other = $this->feed->page($p9, 'rpt_devices', [])['rows'][0]['device_id'];
            if (in_array('device_id', $v->columnNames(), true)) {
                $this->assertSame(0, $this->feed->page($p7, $v->name, ['device_id' => (string) $other])['row_count'], $v->name);
            }
        }
    }

    public function testNothingSecretComesThroughTheFeed(): void
    {
        $all = $this->principal(null);
        foreach (ReportingCatalog::views() as $v) {
            $dump = json_encode($this->feed->page($all, $v->name, ['limit' => '10000']));
            $this->assertStringNotContainsString(ReportingSeed::SECRET, $dump, $v->name);
            $this->assertStringNotContainsString('203.0.113.9', $dump, $v->name);
        }
    }

    public function testViewNamesAndParametersAreAllowListed(): void
    {
        $p = $this->principal([7]);
        $this->assertSame('404 not_found', $this->code(fn () => $this->feed->page($p, 'endpoint_agent_devices', [])));
        $this->assertSame('404 not_found', $this->code(fn () => $this->feed->page($p, 'rpt_devices; DROP TABLE x', [])));
        $this->assertSame('404 not_found', $this->code(fn () => $this->feed->page($p, 'RPT_DEVICES', [])));
        $this->assertSame('403 forbidden', $this->code(fn () => $this->feed->page($this->principal([7], ['rpt_alerts']), 'rpt_devices', [])));
        foreach ([['order' => 'x'], ['sql' => '1'], ['limit' => '0'], ['limit' => '10001'], ['limit' => '-1'], ['limit' => '1;'], ['client_id' => '7 OR 1=1'], ['device_id' => '1,x'],
            ['from' => 'yesterday'], ['cursor' => 'garbage']] as $q) {
            $this->assertSame('422 invalid', $this->code(fn () => $this->feed->page($p, 'rpt_devices', $q)), json_encode($q));
        }
        $this->assertSame(1, $this->feed->page($p, 'rpt_devices', ['limit' => '1'])['row_count']);
    }

    public function testAHostileNameInTheDataIsReturnedAsDataNotSql(): void
    {
        $this->db->execute("UPDATE endpoint_agent_devices SET hostname = ? WHERE device_id = 3", ["x'; DROP TABLE rmm_reporting_tokens; --"]);
        $rows = $this->feed->page($this->principal([7]), 'rpt_devices', [])['rows'];
        $this->assertContains("x'; DROP TABLE rmm_reporting_tokens; --", array_column($rows, 'hostname'));
        $this->db->execute("UPDATE endpoint_agent_devices SET hostname = 'host-a' WHERE device_id = 3");
    }

    // ------------------------------------------------------------------ paging and windows

    public function testKeysetPagingVisitsEveryRowOnceEvenWhenRowsAreInsertedMeanwhile(): void
    {
        $p = $this->principal(null);
        $expected = array_column($this->feed->page($p, 'rpt_devices', ['limit' => '100'])['rows'], 'device_id');
        $seen = [];
        $cursor = null;
        $pages = 0;
        do {
            $r = $this->feed->page($p, 'rpt_devices', ['limit' => '2'] + ($cursor === null ? [] : ['cursor' => $cursor]));
            array_push($seen, ...array_column($r['rows'], 'device_id'));
            $cursor = $r['next_cursor'];
            if ($pages++ === 0) {
                // a device with a LOWER id appears behind the cursor, one with a higher id ahead of it
                $this->db->execute('INSERT INTO endpoint_agent_devices (device_id, install_id, hostname, os, client_id, location_id, link_state, token_hash) VALUES (0, ?, ?, \'linux\', 7, 70, \'linked\', ?)',
                    ['00000000-0000-4000-8000-0000000000aa', 'late', str_repeat('b', 40)]);
            }
        } while ($cursor !== null && $pages < 20);
        $this->assertSame(count($seen), count(array_unique($seen)), 'no row twice');
        $this->assertSame($expected, array_slice($seen, 0, count($expected)), 'the original rows come in key order, none skipped');
        $this->db->execute("DELETE FROM endpoint_agent_devices WHERE hostname = 'late'");
        $this->assertGreaterThan(2, $pages);
    }

    public function testACompositeKeyPagesThroughTheHourlyHealthView(): void
    {
        $p = $this->principal([7]);
        $all = $this->feed->page($p, 'rpt_device_health_hourly', ['limit' => '1000', 'from' => '2000-01-01', 'to' => '2000-01-20']);
        $this->assertSame(0, $all['row_count']);
        $full = $this->feed->page($p, 'rpt_device_health_hourly', ['limit' => '1000'])['rows'];
        $this->assertCount(12, $full);
        $seen = [];
        $cursor = null;
        do {
            $r = $this->feed->page($p, 'rpt_device_health_hourly', ['limit' => '5'] + ($cursor === null ? [] : ['cursor' => $cursor]));
            foreach ($r['rows'] as $row) {
                $seen[] = $row;
            }
            $cursor = $r['next_cursor'];
        } while ($cursor !== null);
        $this->assertSame($full, $seen);
        // a cursor from one view is refused on another
        $c = $this->feed->page($p, 'rpt_device_health_hourly', ['limit' => '1'])['next_cursor'];
        $this->assertSame('422 invalid', $this->code(fn () => $this->feed->page($p, 'rpt_devices', ['cursor' => $c])));
    }

    public function testHotViewsAreCappedToTheWindowAndSnapshotsTakeNoWindow(): void
    {
        $p = $this->principal([7]);
        $this->assertSame('422 invalid', $this->code(fn () => $this->feed->page($p, 'rpt_check_results', ['from' => '2026-01-01', 'to' => '2026-03-01'])));
        $this->assertSame('422 invalid', $this->code(fn () => $this->feed->page($p, 'rpt_check_results', ['from' => '2026-01-01', 'to' => '2026-02-02'])));
        $this->assertSame(0, $this->feed->page($p, 'rpt_check_results', ['from' => '2026-01-01', 'to' => '2026-01-31'])['row_count']);
        // default window is the last 31 days: the seed's rows (recent) are in it
        $this->assertSame(6, $this->feed->page($p, 'rpt_check_results', [])['row_count']);
        // from alone is bounded to 31 days after it
        $this->assertSame(0, $this->feed->page($p, 'rpt_check_results', ['from' => '2020-01-01'])['row_count']);
        // a window that excludes the rows returns none; includes returns them
        $this->assertSame(6, $this->feed->page($p, 'rpt_check_results', ['from' => gmdate('Y-m-d', time() - 5 * 86400), 'to' => gmdate('Y-m-d\TH:i:s\Z', time() + 3600)])['row_count']);
        // live views: from/to filter the declared time column
        $n = $this->feed->page($p, 'rpt_devices', [])['row_count'];
        $this->assertSame($n, $this->feed->page($p, 'rpt_devices', ['from' => '2000-01-01', 'to' => '2100-01-01'])['row_count']);
        $this->assertSame(0, $this->feed->page($p, 'rpt_devices', ['to' => '2000-01-01'])['row_count']);
        $this->assertSame('422 invalid', $this->code(fn () => $this->feed->page($p, 'rpt_device_groups', ['from' => '2026-01-01'])));
    }

    public function testEveryDeclaredTimeAndSortColumnExists(): void
    {
        foreach (ReportingCatalog::views() as $v) {
            $this->assertArrayHasKey($v->name, ReportingFeed::SORT_KEYS);
            foreach (ReportingFeed::SORT_KEYS[$v->name] as $c) {
                $this->assertContains($c, $v->columnNames(), $v->name);
            }
            if (isset(ReportingFeed::TIME_COLUMNS[$v->name])) {
                $this->assertContains(ReportingFeed::TIME_COLUMNS[$v->name], $v->columnNames(), $v->name);
            }
            // the sort key is unique in the seed (a repeated key would make a keyset page skip rows)
            $n = (int) $this->db->fetchOne('SELECT COUNT(*) c FROM (SELECT 1 FROM ' . $v->name . ' GROUP BY ' . implode(',', ReportingFeed::SORT_KEYS[$v->name]) . ' HAVING COUNT(*) > 1) x')['c'];
            $this->assertSame(0, $n, $v->name . ' sort key is not unique');
        }
        $this->assertSame(array_keys(ReportingFeed::SORT_KEYS), array_map(static fn ($v): string => $v->name, ReportingCatalog::views()));
    }

    // ------------------------------------------------------------------ PostgreSQL store scoping (simulated over the same database)

    public function testTheClientsRowsAreFoundByDeviceOrAssetWhenThePostgresCopyHasNoClientId(): void
    {
        $pg = new ReportingFakePostgres($this->db);
        $feed = new ReportingFeed($this->db, $this->clock, $pg);
        $p7 = $this->principal([7]);
        $p9 = $this->principal([9]);
        $h7 = $feed->page($p7, 'rpt_device_health_hourly', ['limit' => '1000']);
        $this->assertNotContains('client_id', $h7['columns'], 'the PostgreSQL copy has no client_id');
        $this->assertNotContains('device_id', $h7['columns']);
        $this->assertCount(12, $h7['rows']);
        $this->assertSame([101, 102], array_values(array_unique(array_column($h7['rows'], 'asset_id'))));
        $this->assertSame([201, 202], array_values(array_unique(array_column($feed->page($p9, 'rpt_device_health_hourly', ['limit' => '1000'])['rows'], 'asset_id'))));
        $c7 = $feed->page($p7, 'rpt_check_results', []);
        $this->assertNotContains('client_id', $c7['columns']);
        $this->assertCount(6, $c7['rows']);
        // client_id is a column of patch history there: filtered directly
        $this->assertCount(2, $feed->page($p7, 'rpt_patch_history', [])['rows']);
        $this->assertSame('403 forbidden', $this->code(fn () => $feed->page($p7, 'rpt_device_health_hourly', ['client_id' => '9'])));
        // a control-only view still reads the control database
        $before = count($pg->sql);
        $feed->page($p7, 'rpt_devices', []);
        $this->assertCount($before, $pg->sql);
        // a client with no devices reads nothing from the store
        $this->assertSame(0, $feed->page($this->principal([4242]), 'rpt_device_health_hourly', [])['row_count']);
        $this->assertSame('422 invalid', $this->code(fn () => $feed->page($p7, 'rpt_device_health_hourly', ['device_id' => '2'])), 'no device_id column in the PostgreSQL copy of this view');
    }

    public function testAStoreFailureIsA503WithoutTheDriverMessage(): void
    {
        $feed = new ReportingFeed($this->db, $this->clock, new ReportingFakePostgres($this->db, true));
        $prev = ini_set('error_log', '/dev/null');   // the feed logs the failure (class name only)
        try {
            $feed->page($this->principal([7]), 'rpt_check_results', []);
            $this->fail('503');
        } catch (ApiError $e) {
            $this->assertSame(503, $e->http);
            $this->assertStringNotContainsString('password', $e->getMessage());
            $this->assertSame('30', $e->headers['Retry-After']);
        } finally {
            ini_set('error_log', (string) $prev);
        }
    }

    // ------------------------------------------------------------------ the HTTP handler

    private function api(?\Closure $limit = null, bool $on = true, bool $insecure = true): ReportingFeedApi
    {
        return new ReportingFeedApi($this->tokens, $this->feed, $limit ?? static fn (): bool => true, static fn (): bool => $on, $insecure);
    }

    /** @param array<string,string> $headers */
    private function req(string $token, string $path = 'rpt_devices', array $query = [], array $headers = [], string $method = 'GET', string $ip = '203.0.113.50'): RmmRequest
    {
        return new RmmRequest($method, 'reporting_feed', $path === '' ? [] : [$path], $query, ['authorization' => 'Bearer ' . $token] + $headers, $ip, null, true, null, null);
    }

    public function testTheHandlerIsOffByDefaultNeedsTlsAndGet(): void
    {
        $c = $this->tokens->create('h', [7], null, $this->exp(), 1);
        $this->assertSame(503, $this->api(on: false)->handle($this->req($c['token']))->status);
        $r = (new ReportingFeedApi($this->tokens, $this->feed, static fn (): bool => true))->handle($this->req($c['token']));
        $this->assertSame(503, $r->status, 'no enabled closure means off');
        $plain = new RmmRequest('GET', 'reporting_feed', ['rpt_devices'], [], ['authorization' => 'Bearer ' . $c['token']], '203.0.113.50', null, false, null, null);
        $this->assertSame(426, $this->api(insecure: false)->handle($plain)->status);
        $this->assertSame(405, $this->api()->handle($this->req($c['token'], method: 'POST'))->status);
        $this->assertSame(404, $this->api()->handle($this->req($c['token'], 'rpt_devices/../x'))->status);
        $this->assertSame(200, $this->api()->handle($this->req($c['token']))->status);
        $this->assertSame(401, $this->api()->handle($this->req('rvrt_nope'))->status);
    }

    public function testJsonCsvEtagAndDiscovery(): void
    {
        $c = $this->tokens->create('h', [7], null, $this->exp(), 1);
        $api = $this->api();
        $r = $api->handle($this->req($c['token']));
        $this->assertSame(200, $r->status);
        $this->assertSame('application/json', $r->headers['Content-Type']);
        $body = json_decode((string) $r->body, true);
        $this->assertSame('rpt_devices', $body['view']);
        $this->assertSame(3, $body['row_count']);
        $this->assertArrayHasKey('server_time', $body);
        $this->assertNull($body['next_cursor']);
        // revalidation
        $again = $api->handle($this->req($c['token'], headers: ['if-none-match' => $r->headers['ETag']]));
        $this->assertSame(304, $again->status);
        $this->assertNull($again->body);
        // CSV
        $csv = $api->handle($this->req($c['token'], query: ['limit' => '2'], headers: ['accept' => 'text/csv']));
        $this->assertStringStartsWith('text/csv', $csv->headers['Content-Type']);
        $lines = explode("\n", trim((string) $csv->body));
        $this->assertCount(3, $lines);
        $this->assertStringStartsWith('device_id,client_id,site_id,asset_id,hostname', $lines[0]);
        $this->assertNotEmpty($csv->headers['X-Next-Cursor']);
        // discovery lists exactly the allowed views with their columns
        $d = json_decode((string) $api->handle($this->req($c['token'], ''))->body, true);
        $names = array_column($d['views'], 'view');
        $this->assertNotContains('rpt_audit_events', $names);
        $this->assertSame(count(array_filter(ReportingCatalog::views(), static fn ($v): bool => $v->clientScoped)), count($names));
        $this->assertSame('device_id', $d['views'][0]['columns'][0]['name']);
    }

    public function testCsvNeutralisesFormulaCells(): void
    {
        $this->db->execute('UPDATE endpoint_agent_devices SET hostname = ? WHERE device_id = 3', ['=HYPERLINK("http://x","y")']);
        $c = $this->tokens->create('h', [7], null, $this->exp(), 1);
        $csv = (string) $this->api()->handle($this->req($c['token'], headers: ['accept' => 'text/csv']))->body;
        $this->assertStringContainsString("'=HYPERLINK", $csv);
        $this->assertStringNotContainsString(',=HYPERLINK', $csv);
        $this->db->execute("UPDATE endpoint_agent_devices SET hostname = 'host-a' WHERE device_id = 3");
    }

    public function testRateLimitAndFailedAuthBudgetAreEnforcedPerTokenAndAddress(): void
    {
        $c = $this->tokens->create('h', [7], null, $this->exp(), 1, null, 3);
        $buckets = [];
        $limit = function (string $b, int $n, int $w) use (&$buckets): bool {
            $buckets[$b] = ($buckets[$b] ?? 0) + 1;

            return $buckets[$b] <= $n;
        };
        $api = $this->api($limit);
        for ($i = 0; $i < 3; $i++) {
            $this->assertSame(200, $api->handle($this->req($c['token']))->status);
        }
        $r = $api->handle($this->req($c['token']));
        $this->assertSame(429, $r->status);
        $this->assertSame('60', $r->headers['Retry-After']);
        $this->assertArrayHasKey('reporting_feed:' . $c['token_id'], $buckets);
        for ($i = 0; $i < 25; $i++) {
            $last = $api->handle($this->req('rvrt_' . str_repeat('a', 12) . '_' . str_repeat('b', 64), ip: '198.51.100.7'))->status;
        }
        $this->assertSame(429, $last, 'guessing tokens is throttled per address');
    }

    public function testUseIsAggregatedPerHourAndAuditedOncePerTokenHourWithoutTheSecret(): void
    {
        $c = $this->tokens->create('usage', [7], null, $this->exp(), 1);
        $api = $this->api();
        for ($i = 0; $i < 3; $i++) {
            $api->handle($this->req($c['token']));
        }
        $u = $this->db->fetchAll('SELECT * FROM rmm_reporting_token_usage WHERE token_id = ?', [$c['token_id']]);
        $this->assertCount(1, $u);
        $this->assertSame(3, (int) $u[0]['requests']);
        $this->assertSame(9, (int) $u[0]['rows_returned']);
        $reads = $this->db->fetchAll("SELECT * FROM audit_events WHERE event_type = 'reporting.feed.read'");
        $this->assertCount(1, $reads);
        $this->assertStringNotContainsString(substr($c['token'], -64), json_encode($reads));
        $this->assertNotNull($this->db->fetchOne('SELECT last_used_at FROM rmm_reporting_tokens WHERE token_id = ?', [$c['token_id']])['last_used_at']);
        $this->clock->advance(3600);
        $api->handle($this->req($c['token']));
        $this->assertCount(2, $this->db->fetchAll('SELECT 1 FROM rmm_reporting_token_usage WHERE token_id = ?', [$c['token_id']]));
        $this->clock->advance(-3600);
    }

    public function testErrorsNeverEchoTheTokenOrASqlFragment(): void
    {
        $c = $this->tokens->create('e', [7], null, $this->exp(), 1);
        $r = $this->api()->handle($this->req($c['token'], 'rpt_devices', ['client_id' => "7' OR '1'='1"]));
        $this->assertSame(422, $r->status);
        $this->assertStringNotContainsString($c['token'], (string) $r->body);
        $this->assertStringNotContainsString('OR', (string) $r->body);
        $bad = $this->api()->handle($this->req($c['token'], 'rpt_devices', ['x<script>' => '1']));
        $this->assertStringNotContainsString('<script>', (string) $bad->body);
    }
}

final class ReportingClock implements ClockInterface
{
    private int $offset = 0;

    public function now(): \DateTimeImmutable
    {
        return (new \DateTimeImmutable('@' . (time() + $this->offset)))->setTimezone(new \DateTimeZone('UTC'));
    }

    public function advance(int $seconds): void
    {
        $this->offset += $seconds;
    }
}

final class ReportingNoRequest implements RequestContextInterface
{
    public function ipAddress(): ?string
    {
        return null;
    }

    public function userAgent(): ?string
    {
        return null;
    }

    public function requestId(): ?string
    {
        return null;
    }
}

/** Stands in for the PostgreSQL store: runs the (double-quoted) SQL on the MariaDB test database with the quotes turned into backticks. */
final class ReportingFakePostgres implements PostgresConnectionInterface
{
    /** @var list<string> */
    public array $sql = [];

    public function __construct(private readonly DatabaseInterface $db, private readonly bool $fail = false)
    {
    }

    public function query(string $sql, array $params = []): array
    {
        $this->sql[] = $sql;
        if ($this->fail) {
            throw new \RuntimeException('connection to host with password=hunter2 refused');
        }

        return $this->db->fetchAll(str_replace('"', '`', $sql), $params);
    }

    public function queryOne(string $sql, array $params = []): ?array
    {
        return $this->query($sql, $params)[0] ?? null;
    }

    public function value(string $sql, array $params = []): mixed
    {
        return null;
    }

    public function execute(string $sql, array $params = []): int
    {
        throw new \LogicException('the feed never writes');
    }

    public function transaction(callable $callback): mixed
    {
        return $callback($this);
    }

    public function inTransaction(): bool
    {
        return false;
    }

    public function serverVersion(): string
    {
        return '18.0';
    }

    public function close(): void
    {
    }
}
