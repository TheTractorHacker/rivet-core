<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Rmm\Instant\InstantFiles;
use RivetCore\Tests\Support\AutomationTestCase;
use RivetCore\Tests\Support\RmmHarness;

/** Runs at a computer start and instant job delivery, both switched on: neither gives a job another way to the computer than the ordinary job request with all its checks. */
final class ScheduleStartWithInstantDeliveryTest extends AutomationTestCase
{
    private const CAPS = ['job:powershell', 'job:shell', 'job:collect', 'instant:jobs'];

    private string $dir = '';
    /** @var resource */
    private $hub;
    private int $dev = 0;
    private string $tok = '';

    protected function makeHarness(): RmmHarness
    {
        parent::makeHarness();   // sets the event bus
        $this->dir = sys_get_temp_dir() . '/rinst_' . bin2hex(random_bytes(4));
        mkdir($this->dir, 0700);

        return new RmmHarness(null, null, ['allow_linux' => true, 'instant_dir' => $this->dir], false, null, new \RivetCore\Tests\Support\AllowUsersPolicy([1 => true, 10 => true]), null, $this->bus);
    }

    protected function setUp(): void
    {
        parent::setUp();
        $files = new InstantFiles($this->dir);
        $files->ensureKey();
        $hub = stream_socket_server('udg://' . $files->socket(0), $no, $why, STREAM_SERVER_BIND);
        self::assertIsResource($hub);
        stream_set_blocking($hub, false);
        $this->hub = $hub;
        $files->write($files->status(0), (string) json_encode(['at' => time(), 'started_at' => time() - 3600, 'connected' => 1, 'limit' => 190, 'last_full_at' => 0, 'devices' => []]));
        $this->features(['instant_jobs' => true]);
        [$this->dev, $this->tok] = $this->device('K-1');
        $script = $this->h->module->scriptActions()->createScript($this->tech, ['name' => 'Kiosk', 'language' => 'powershell', 'body' => "Get-Date\n", 'params' => []]);
        self::assertTrue($script->ok, $script->message);
        $r = $this->h->module->scriptActions()->saveSchedule($this->admin, null, ['name' => 'Kiosk start', 'library_script_id' => $script->data['script']['script_id'],
            'target' => ['type' => 'client', 'id' => $this->h->clientA], 'kind' => 'interval', 'interval_s' => 2592000, 'on_start' => true]);
        self::assertTrue($r->ok, $r->message);
        $this->h->module->housekeeping()->run();   // tells the check-ins that there is a start schedule
        $this->ci(40000);
    }

    protected function tearDown(): void
    {
        if ($this->dir !== '') {
            array_map('unlink', glob($this->dir . '/*') ?: []);
            @rmdir($this->dir);
        }
        parent::tearDown();
    }

    /** @return array<string,mixed> */
    private function ci(int $uptime): array
    {
        $this->h->rateCalls = [];

        return $this->checkin($this->tok, self::CAPS, ['collected_at' => gmdate('Y-m-d\TH:i:s\Z', $this->h->clock->now()->getTimestamp()), 'metrics' => ['cpu_pct' => 5.0, 'uptime_s' => $uptime]]);
    }

    /** @return list<array<string,mixed>> */
    private function heard(): array
    {
        $out = [];
        while (($m = @stream_socket_recvfrom($this->hub, 65536)) !== false && $m !== '') {
            $d = (array) json_decode($m, true);
            unset($d['at']);
            $out[] = $d;
        }

        return $out;
    }

    /** What the agent gets when it asks for jobs, which is all a signal makes it do. @return list<string> job ids */
    private function fetch(): array
    {
        [$code, , $r] = $this->h->call('GET', 'agent_jobs', null, $this->tok);
        self::assertSame(200, $code);

        return array_column($r['jobs'], 'job_id');
    }

    private function restart(): void
    {
        $this->setClock(300);
        $this->h->module->housekeeping()->run();
        $response = $this->ci(45);
        self::assertArrayHasKey('instant', $response, 'the check-in that notes a start still hands out the ticket');
        $this->h->module->housekeeping()->run();
    }

    public function testAStartRunIsNotSignalledAndComesWithTheOrdinaryRequest(): void
    {
        $this->restart();
        $jobs = array_column($this->jobs($this->dev), 'job_id');
        self::assertCount(1, $jobs);
        self::assertSame([], $this->heard(), 'a scheduled job waits for the check-in, also one of a start');
        self::assertSame($jobs, $this->fetch());
    }

    public function testASuspensionStopsTheStartRunAndASignalDeliversNothing(): void
    {
        $dev = $this->h->module->devices()->find($this->dev);
        self::assertNotNull($dev);
        self::assertTrue($this->h->module->jobs()->create($dev, 'powershell', 'Get-Date', [], null, false, 1)['ok']);
        self::assertSame([['jobs' => [$this->dev]]], $this->heard());
        $r = $this->h->module->suspensionActions()->suspend($this->admin, ['scope_type' => 'device', 'scope_id' => $this->dev, 'reason' => 'incident 42']);
        self::assertTrue($r->ok, $r->message);
        self::assertSame([], $this->fetch(), 'the signalled agent asks, and the suspension answers');
        $before = count($this->jobs($this->dev));
        $this->restart();
        self::assertCount($before, $this->jobs($this->dev), 'no job for the start');
        self::assertSame([], $this->fetch());
        self::assertSame([], $this->heard());
    }

    public function testTheJobsSwitchStopsBoth(): void
    {
        $this->features(['instant_jobs' => true, 'jobs' => false]);
        $this->setClock(300);
        self::assertArrayNotHasKey('instant', $this->ci(45));
        $this->h->module->housekeeping()->run();
        self::assertSame([], $this->jobs($this->dev));
        self::assertSame([], $this->heard());
        self::assertNotSame(200, $this->h->call('GET', 'agent_jobs', null, $this->tok)[0]);
    }
}
