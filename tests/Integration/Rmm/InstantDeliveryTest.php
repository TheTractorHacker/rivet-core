<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Rmm\Instant\InstantDelivery;
use RivetCore\Rmm\Instant\InstantFiles;
use RivetCore\Rmm\Instant\InstantTicket;
use RivetCore\Tests\Support\RmmHarness;
use RivetCore\Tests\Support\RmmTestCase;

/** The web application's side of instant job delivery: when it signals, what a check-in offers, and what the status page says. */
final class InstantDeliveryTest extends RmmTestCase
{
    private const CAPS = ['job:powershell', 'job:collect', 'instant:jobs'];

    private string $dir = '';
    private InstantFiles $files;
    /** @var resource */
    private $hub;
    private int $dev = 0;
    private string $tok = '';

    protected function setUp(): void
    {
        parent::setUp();
        $this->dir = sys_get_temp_dir() . '/rinst_' . bin2hex(random_bytes(4));
        mkdir($this->dir, 0700);
        $this->files = new InstantFiles($this->dir);
        $this->h = new RmmHarness(null, null, ['instant_dir' => $this->dir]);
        $this->h->enable();
        $this->features(['instant_jobs' => true]);
        $this->h->asset(['name' => 'PC-1', 'serial' => 'SER-I1']);
        [, , $j] = $this->h->enroll($this->h->token(), $this->h::device(['serial' => 'SER-I1', 'hostname' => 'PC-1']));
        [$this->dev, $this->tok] = [(int) $j['device_id'], (string) $j['device_token']];
        $this->files->ensureKey();
        $hub = stream_socket_server('udg://' . $this->files->socket(0), $no, $why, STREAM_SERVER_BIND);
        self::assertIsResource($hub);
        stream_set_blocking($hub, false);
        $this->hub = $hub;
        $this->processState();
    }

    protected function tearDown(): void
    {
        if ($this->dir !== '') {   // '' when the test was skipped before it began
            array_map('unlink', glob($this->dir . '/*') ?: []);
            rmdir($this->dir);
        }
        parent::tearDown();
    }

    /** @param array<string,bool> $on */
    private function features(array $on): void
    {
        self::assertSame([], $this->h->module->settings()->update(['features_json' => $on + ['monitoring' => true, 'metrics' => true, 'jobs' => true, 'updates' => true, 'scripts' => true]]));
    }

    /** @param array<string,mixed> $over */
    private function processState(array $over = []): void
    {
        $this->files->write($this->files->status(0), (string) json_encode($over + ['at' => time(), 'started_at' => time() - 3600, 'connected' => 1, 'limit' => 190, 'last_full_at' => 0, 'follows_key' => true, 'devices' => [$this->dev]]));
    }

    /** @return list<array<string,mixed>> the messages the process would have read */
    private function heard(): array
    {
        $out = [];
        while (($m = @stream_socket_recvfrom($this->hub, 65536)) !== false && $m !== '') {
            $d = json_decode($m, true);
            self::assertIsArray($d);
            self::assertLessThan(5000, abs($d['at'] - microtime(true) * 1000));
            unset($d['at']);
            $out[] = $d;
        }

        return $out;
    }

    /** @param array<string,mixed> $opts */
    private function queue(int $userId = 1, array $opts = []): bool
    {
        $row = $this->h->module->devices()->find($this->dev);
        self::assertNotNull($row);

        return $this->h->module->jobs()->create($row, 'powershell', 'Get-Date', [], null, false, $userId, $opts)['ok'];
    }

    /**
     * @param list<string> $caps
     * @return array<string,mixed>
     */
    private function checkin(array $caps = self::CAPS): array
    {
        [$code, , $r] = $this->h->checkin($this->tok, ['capabilities' => $caps]);
        self::assertSame(200, $code);

        return $r;
    }

    public function testAJobOfAPersonIsSignalledAndTheMessageHoldsNothingButTheDevice(): void
    {
        self::assertTrue($this->queue());
        self::assertSame([['jobs' => [$this->dev]]], $this->heard());
        self::assertTrue($this->queue(0));
        self::assertSame([], $this->heard(), 'a job of the scheduler waits for the check-in as before');
        $this->features(['instant_jobs' => false]);
        self::assertTrue($this->queue());
        self::assertSame([], $this->heard(), 'off means off');
    }

    public function testTheSignalFollowsTheCommitAndARollbackSendsNothing(): void
    {
        $sql = $this->h->module->sql();
        $sql->transaction(function (): void {
            self::assertTrue($this->queue());
            self::assertTrue($this->queue());
            self::assertSame([], $this->heard(), 'nothing before the commit');
        });
        self::assertSame([['jobs' => [$this->dev]]], $this->heard(), 'one message for the transaction');
        try {
            $sql->transaction(function (): void {
                self::assertTrue($this->queue());
                throw new \DomainException('no');
            });
            self::fail('must throw');
        } catch (\DomainException) {
        }
        self::assertSame([], $this->heard());
        $sql->transaction(static fn (): int => 1);
        self::assertSame([], $this->heard(), 'and the rolled back one is not sent by a later transaction');
        self::assertTrue($this->queue());
        self::assertCount(1, $this->heard());
    }

    public function testAMissingOrStuckProcessNeitherFailsNorDelaysTheRequest(): void
    {
        self::assertTrue($this->queue());
        // stuck: it exists and never reads
        $began = microtime(true);
        for ($i = 0; $i < 700; ++$i) {
            $this->h->module->instantDelivery()->signal($this->dev);
        }
        self::assertLessThan(2.0, microtime(true) - $began);
        // gone: the socket file is left behind, then everything is gone
        fclose($this->hub);
        self::assertTrue($this->queue());
        unlink($this->files->socket(0));
        self::assertTrue($this->queue());
        unlink($this->files->status(0));
        self::assertArrayNotHasKey('instant', $this->checkin());
    }

    public function testACheckInOffersATicketOnlyWhenItCanBeUsed(): void
    {
        $r = $this->checkin();
        self::assertContains('instant:jobs', $r['features']);
        self::assertSame(['ticket', 'hold_s'], array_keys($r['instant']));
        self::assertSame($this->dev, InstantTicket::verify($this->files->key(), $r['instant']['ticket'], time())['device'] ?? null);

        self::assertArrayNotHasKey('instant', $this->checkin(['job:powershell']), 'an agent that did not announce it');
        $this->processState(['at' => time() - 3600]);
        self::assertArrayNotHasKey('instant', $this->checkin(), 'a process not seen for an hour');
        $this->processState(['at' => time() - 60]);
        self::assertArrayHasKey('instant', $this->checkin(), 'a restart does not switch it off');
        $this->h->q("UPDATE endpoint_agent_devices SET link_state = 'pending_approval' WHERE device_id = {$this->dev}");
        self::assertArrayNotHasKey('instant', $this->checkin(), 'a device that waits for approval');
        $this->h->q("UPDATE endpoint_agent_devices SET link_state = 'linked' WHERE device_id = {$this->dev}");
        $this->features(['instant_jobs' => false]);
        $r = $this->checkin();
        self::assertArrayNotHasKey('instant', $r);
        self::assertNotContains('instant:jobs', $r['features'] ?? []);
    }

    public function testTheTicketIsNoCredentialForTheJobPath(): void
    {
        $ticket = $this->checkin()['instant']['ticket'];
        self::assertSame(401, $this->h->call('GET', 'agent_jobs', null, $ticket)[0]);
    }

    public function testRevokeRetireAndRotateEndTheConnection(): void
    {
        $s = $this->h->module->deviceService();
        self::assertTrue($s->rotate($this->dev, 1));
        self::assertTrue($s->revoke($this->dev, 'lost', 1));
        $this->h->module->sql()->transaction(function () use ($s): void {
            self::assertCount(2, $this->heard());
            self::assertTrue($s->retire($this->dev, 1));
            self::assertSame([], $this->heard(), 'after the commit');
        });
        self::assertSame([['drop' => [$this->dev]]], $this->heard());
    }

    public function testManyDevicesAreDroppedInFewMessagesAndTheAnswerSaysWhetherAllOfThemWereHandedOver(): void
    {
        $d = $this->h->module->instantDelivery();
        self::assertTrue($d->dropMany([]));
        self::assertTrue($d->dropMany([...range(1, 1200), 5, 0, -1]));
        $heard = $this->heard();
        self::assertSame([500, 500, 200], array_map(static fn (array $m): int => count($m['drop']), $heard));
        self::assertSame(range(1, 1200), array_merge(...array_column($heard, 'drop')));
        $this->h->module->sql()->transaction(function () use ($d): void {
            self::assertFalse($d->dropMany([1]), 'not yet: it waits for the commit');
            self::assertSame([], $this->heard());
        });
        self::assertSame([['drop' => [1]]], $this->heard());
        // the service does not read: the queue of its socket is full
        $path = $this->files->socket(0);
        $full = [];
        do {
            $s = stream_socket_client('udg://' . $path);
            self::assertIsResource($s);
            stream_set_blocking($s, false);
            $full[] = $s;   // each sender has a limit of its own, so several are needed
            for ($n = 0; @fwrite($s, '{}') === 2; ++$n);
        } while ($n > 0 && count($full) < 200);
        $began = microtime(true);
        self::assertFalse($d->dropMany([1, 2]));
        self::assertGreaterThan(1.5, microtime(true) - $began);
        self::assertLessThan(4.0, microtime(true) - $began);
        // it runs (its state is fresh) but its socket is gone; then it does not run at all
        fclose($this->hub);
        unlink($path);
        self::assertFalse($d->dropMany([1]));
        unlink($this->files->status(0));
        self::assertTrue($d->dropMany([1]));
    }

    public function testSwitchingOffRefusesEveryTicketThatIsOut(): void
    {
        $ticket = fn (): string => $this->checkin()['instant']['ticket'];
        $valid = fn (string $t): bool => InstantTicket::verify($this->files->key(), $t, time()) !== null;
        $all = ['monitoring' => true, 'metrics' => true, 'jobs' => true, 'updates' => true, 'scripts' => true, 'instant_jobs' => true];
        $t = $ticket();
        $this->features(['instant_jobs' => true, 'patching' => true]);
        self::assertTrue($valid($t), 'another change leaves the tickets alone');
        foreach ([['features_json' => ['instant_jobs' => false] + $all], ['features_json' => ['jobs' => false] + $all], ['enabled' => 0]] as $off) {
            $t = $ticket();
            self::assertSame([], $this->h->module->settings()->update($off));
            self::assertFalse($valid($t));
            self::assertSame([], $this->h->module->settings()->update(['enabled' => 1, 'features_json' => $all]));
            self::assertTrue($valid($ticket()), 'on again: the next check-in brings a new one');
        }
        // after the commit, and not at all after a rollback
        $t = $ticket();
        $this->h->module->sql()->transaction(function () use ($valid, $t): void {
            $this->features(['instant_jobs' => false]);
            self::assertTrue($valid($t));
        });
        self::assertFalse($valid($t));
        $this->features(['instant_jobs' => true]);

        $d = $this->h->module->instantDelivery();
        $t = $ticket();
        $this->processState(['follows_key' => false]);
        $log = ini_set('error_log', '/dev/null');
        self::assertFalse($d->dropAll(), 'a service from before this release would refuse the new tickets too');
        ini_set('error_log', (string) $log);
        self::assertTrue($valid($t));
        $this->processState();
        self::assertTrue($d->dropAll());
        self::assertFalse($valid($t));
        $bare = new RmmHarness();
        self::assertTrue($bare->module->instantDelivery()->dropAll(), 'nothing is set up');
    }

    /** The other ways a credential ends: a rejected enrollment, and a device that a reinstall replaces. */
    public function testEnrollmentDecisionsEndTheConnectionToo(): void
    {
        $enroll = fn (): array => $this->h->enroll($this->h->token(), $this->h::device(['serial' => 'SER-I1', 'hostname' => 'PC-1']))[2];
        $second = (int) $enroll()['device_id'];
        $third = (int) $enroll()['device_id'];
        self::assertNotSame($this->dev, $second);
        self::assertNotSame($second, $third);
        $this->heard();
        self::assertTrue($this->h->module->deviceService()->reject($third, 1)['ok']);
        self::assertSame([['drop' => [$third]]], $this->heard());
        $fourth = (int) $enroll()['device_id'];
        $asset = (int) $this->h->one("SELECT asset_id FROM endpoint_agent_devices WHERE device_id = {$this->dev}");
        self::assertTrue($this->h->module->enrollment()->resolvePending($second, 'link', $asset, 1)['ok']);
        $dropped = array_merge(...array_column($this->heard(), 'drop'));
        sort($dropped);
        self::assertSame([$this->dev, $fourth], $dropped, 'the replaced device and the other waiting reinstall');
    }

    public function testTheStatusPageSaysWhetherItWorks(): void
    {
        $state = fn (): string => $this->h->module->instantDelivery()->health()['state'];
        $this->checkin();
        $h = $this->h->module->instantDelivery()->health();
        self::assertSame([InstantDelivery::STATE_WORKING, 'Instant delivery: working', 1, 190, 1], [$h['state'], $h['summary'], $h['connected'], $h['limit'], $h['capable']]);
        self::assertTrue($this->h->module->instantDelivery()->connected($this->dev));
        self::assertFalse($this->h->module->instantDelivery()->connected($this->dev + 1));
        $this->processState(['last_full_at' => time() - 10]);
        self::assertSame(InstantDelivery::STATE_FULL, $state());
        $this->processState(['connected' => 0, 'devices' => []]);
        self::assertSame(InstantDelivery::STATE_NOT_REACHABLE, $state());
        $this->processState(['connected' => 0, 'devices' => [], 'started_at' => time()]);
        self::assertSame(InstantDelivery::STATE_WAITING, $state());
        $this->processState(['at' => time() - 60]);
        self::assertSame([InstantDelivery::STATE_NOT_RUNNING, 'Instant delivery: not reachable, using check-ins'], [$state(), $this->h->module->instantDelivery()->health()['summary']]);
        $this->features(['instant_jobs' => false]);
        self::assertSame(InstantDelivery::STATE_OFF, $state());
        $bare = new RmmHarness();
        $bare->enable();
        self::assertSame([], $bare->module->settings()->update(['features_json' => ['jobs' => true, 'instant_jobs' => true]]));
        self::assertSame(InstantDelivery::STATE_NOT_SET_UP, $bare->module->instantDelivery()->health()['state']);
    }
}
