<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Rmm\Instant;

use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Instant\InstantFiles;
use RivetCore\Rmm\Instant\InstantShard;
use RivetCore\Rmm\Instant\InstantTicket;

/** One process of the instant delivery service over real sockets, its loop driven by the test. */
final class InstantShardTest extends TestCase
{
    private string $dir = '';
    private InstantFiles $files;
    private InstantShard $shard;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/rinst_' . bin2hex(random_bytes(4));
        mkdir($this->dir, 0700);
        $this->files = new InstantFiles($this->dir);
        $this->start();
    }

    protected function tearDown(): void
    {
        if ($this->dir !== '') {
            array_map('unlink', glob($this->dir . '/*') ?: []);
            rmdir($this->dir);
        }
    }

    private function start(int $max = 10, float $rate = 100.0): void
    {
        $this->shard = new InstantShard($this->files, InstantShard::listen($this->files), 0, $max, $rate);
        $this->shard->open();
    }

    private function ticks(int $n = 5): void
    {
        for ($i = 0; $i < $n; ++$i) {
            $this->shard->tick(0.01);
        }
    }

    private function ticket(int $dev, ?int $iat = null): string
    {
        return InstantTicket::mint($this->files->key(), $dev, $iat ?? time(), 900);
    }

    /** @return resource */
    private function ask(string $ticket, string $query = 'hold=50&after=0', string $path = '/api/v1/agent_instant', string $method = 'GET')
    {
        $s = stream_socket_client('unix://' . $this->files->agents(), $no, $why, 2);
        self::assertIsResource($s);
        fwrite($s, "$method $path?$query HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer $ticket\r\n\r\n");
        stream_set_blocking($s, false);
        $this->ticks();

        return $s;
    }

    /**
     * @param resource $s
     * @return array{0:int,1:array<string,mixed>}|null null while nothing was answered
     */
    private function answer($s): ?array
    {
        $raw = (string) stream_get_contents($s);
        if ($raw === '') {
            return null;
        }
        [$head, $body] = explode("\r\n\r\n", $raw, 2);

        return [(int) substr($head, 9, 3), (array) json_decode($body, true)];
    }

    /** @param array<string,mixed> $m */
    private function tell(array $m): void
    {
        $c = stream_socket_client('udg://' . $this->files->socket(0));
        self::assertIsResource($c);
        fwrite($c, (string) json_encode($m));
        $this->ticks();
    }

    public function testASignalAnswersOnlyThatDevice(): void
    {
        $a = $this->ask($this->ticket(1));
        $b = $this->ask($this->ticket(2));
        self::assertNull($this->answer($a));
        $this->tell(['jobs' => [1], 'at' => 1000 * time()]);
        self::assertSame([200, ['check_jobs' => true, 'at' => 1000 * time()]], $this->answer($a));
        self::assertNull($this->answer($b), 'another device (another tenant) hears nothing');
    }

    public function testASignalBetweenTwoRequestsIsRememberedOnce(): void
    {
        $at = 1000 * time();
        $this->tell(['jobs' => [1], 'at' => $at]);
        self::assertSame(true, $this->answer($this->ask($this->ticket(1)))[1]['check_jobs'] ?? null);
        self::assertNull($this->answer($this->ask($this->ticket(1), "hold=50&after=$at")), 'an agent that already has it waits');
    }

    public function testWhoMayNotConnect(): void
    {
        self::assertSame(401, $this->answer($this->ask(''))[0] ?? 0);
        self::assertSame(401, $this->answer($this->ask(InstantTicket::mint('other', 1, time(), 900)))[0] ?? 0);
        self::assertSame(401, $this->answer($this->ask($this->ticket(1, time() - 1000)))[0] ?? 0, 'expired');
        self::assertSame(404, $this->answer($this->ask($this->ticket(1), '', '/api/v1/agent_jobs'))[0] ?? 0);
        self::assertSame(405, $this->answer($this->ask($this->ticket(1), '', '/api/v1/agent_instant', 'POST'))[0] ?? 0);
    }

    public function testARevokedDeviceIsToldOnceAndThenRefused(): void
    {
        $old = $this->ticket(1);
        $s = $this->ask($old);
        $at = 1000 * time() + 999;
        $this->tell(['drop' => [1], 'at' => $at]);
        self::assertSame(true, $this->answer($s)[1]['check_jobs'] ?? null, 'its next job request tells the agent that the credential ended');
        self::assertSame(401, $this->answer($this->ask($old))[0] ?? 0);
        self::assertNull($this->answer($this->ask($this->ticket(1, time() + 2), "after=$at")), 'a ticket made after a new enrollment works');
        self::assertNull($this->answer($this->ask($this->ticket(2))), 'other devices are untouched');
    }

    /** Switching off replaces the key: nobody keeps waiting, no old ticket gets in, also after a restart. */
    public function testANewKeyEndsEveryConnectionAndEveryOldTicket(): void
    {
        $old = $this->ticket(7);
        $a = $this->ask($old);
        $b = $this->ask($this->ticket(8));
        self::assertNull($this->answer($a));
        self::assertTrue($this->files->rotateKey());
        self::assertSame([], glob($this->dir . '/*.tmp'));
        usleep(1_050_000);
        $this->ticks();
        self::assertSame([401, 'ticket_invalid'], [($x = $this->answer($a))[0] ?? 0, $x[1]['code'] ?? '']);
        self::assertSame(401, $this->answer($b)[0] ?? 0);
        self::assertSame(401, $this->answer($this->ask($old))[0] ?? 0);
        $new = $this->ask($this->ticket(7));
        self::assertNull($this->answer($new), 'a ticket of the new key waits as usual');
        file_put_contents($this->dir . '/key', 'broken');
        usleep(1_050_000);
        $this->ticks();
        self::assertNull($this->answer($new), 'a key that cannot be read changes nothing');
        self::assertTrue($this->files->rotateKey());
        $this->start();
        self::assertSame(401, $this->answer($this->ask($old))[0] ?? 0, 'a restarted process does not know the old key');
    }

    public function testOneDeviceCannotTakeEveryPlace(): void
    {
        $s = [];
        for ($i = 0; $i < 4; ++$i) {
            $s[] = $this->ask($this->ticket(1));
        }
        self::assertSame([200, ['check_jobs' => false]], $this->answer($s[0]));
        self::assertNotNull($this->answer($s[1]));
        self::assertNull($this->answer($s[2]));
        self::assertNull($this->answer($s[3]));
        for ($i = 0; $i < 20; ++$i) {
            $s[] = $this->ask($this->ticket(1));
        }
        self::assertSame(429, $this->answer($s[23])[0] ?? 0, 'and cannot spin');
        self::assertNull($this->answer($this->ask($this->ticket(2))));
    }

    public function testAFullProcessSaysSo(): void
    {
        $this->start(3);
        $s = [];
        for ($i = 1; $i <= 4; ++$i) {
            $s[] = $this->ask($this->ticket($i));
        }
        self::assertNull($this->answer($s[2]));
        $this->ticks(60);   // a full process leaves new connections to the others for a moment
        $a = $this->answer($s[3]);
        self::assertSame([503, 'full'], [$a[0] ?? 0, $a[1]['code'] ?? '']);
        fclose($s[0]);
        $this->ticks();
        self::assertNull($this->answer($this->ask($this->ticket(5))), 'a closed connection frees its place');
    }

    public function testSilentConnectionsNeverTakeAnAgentsPlace(): void
    {
        $this->start(3);
        $silent = [];
        for ($i = 0; $i < 200; ++$i) {
            $c = stream_socket_client('unix://' . $this->files->agents());
            self::assertIsResource($c);
            $silent[] = $c;
            if ($i % 10 === 0) {
                $this->ticks(1);
            }
        }
        for ($i = 1; $i <= 3; ++$i) {
            $s[$i] = $this->ask($this->ticket($i));
            self::assertNull($this->answer($s[$i]), "agent $i has its place");
        }
        $late = $this->ask($this->ticket(4));
        $this->ticks(60);
        self::assertSame(503, $this->answer($late)[0] ?? 0, 'the limit counts agents');
        stream_set_blocking($silent[0], false);
        self::assertSame('', (string) fread($silent[0], 10));
        self::assertTrue(feof($silent[0]), 'the oldest silent one was closed');
        $this->tell(['jobs' => [2], 'at' => 1000 * time()]);
        self::assertSame(true, $this->answer($s[2])[1]['check_jobs'] ?? null);
    }

    public function testAWrongOrFutureStampDoesNotHideASignal(): void
    {
        $now = 1000 * time();
        $this->tell(['jobs' => [1], 'at' => $now]);
        self::assertSame(['check_jobs' => true, 'at' => $now], $this->answer($this->ask($this->ticket(1), 'after=999999999999999'))[1] ?? null);
        // the clock was an hour ahead and is set back: the next signal has a lower stamp
        $this->tell(['jobs' => [2], 'at' => $now + 3600000]);
        $this->tell(['jobs' => [2], 'at' => $now]);
        self::assertSame(['check_jobs' => true, 'at' => $now], $this->answer($this->ask($this->ticket(2), 'after=' . ($now + 3600000)))[1] ?? null);
        self::assertNull($this->answer($this->ask($this->ticket(2), "after=$now")), 'and only once');
    }

    public function testASignalToTheWholeFleetIsPaced(): void
    {
        $this->start(50, 5.0);
        $s = [];
        for ($i = 1; $i <= 20; ++$i) {
            $s[] = $this->ask($this->ticket($i));
        }
        $this->tell(['jobs' => range(1, 20), 'at' => 1000 * time()]);
        $n = count(array_filter($s, fn ($x): bool => $this->answer($x) !== null));
        self::assertGreaterThanOrEqual(5, $n);
        self::assertLessThan(9, $n);
        // an agent that asks again meanwhile does not jump the queue, and is not forgotten either
        $again = [];
        for ($i = 13; $i <= 20; ++$i) {
            fclose($s[$i - 1]);
            $again[] = $this->ask($this->ticket($i));
        }
        self::assertLessThan(4, count(array_filter($again, fn ($x): bool => $this->answer($x) !== null)));
        for ($end = microtime(true) + 6; microtime(true) < $end && count(array_filter($again, static fn ($x): bool => !feof($x))) > 0;) {
            $this->ticks(1);
            foreach ($again as $x) {
                stream_get_contents($x);
            }
        }
        self::assertCount(0, array_filter($again, static fn ($x): bool => !feof($x)));
    }

    public function testRubbishOnBothSidesIsIgnored(): void
    {
        foreach (['', 'x', '[]', '{"jobs":"1","at":1}', '{"jobs":[1]}', '{"jobs":[null,-1,"a",{}],"at":5}'] as $m) {
            $c = stream_socket_client('udg://' . $this->files->socket(0));
            self::assertIsResource($c);
            if ($m !== '') {
                fwrite($c, $m);
            }
        }
        $this->ticks();
        $s = stream_socket_client('unix://' . $this->files->agents());
        self::assertIsResource($s);
        fwrite($s, "\x16\x03\x01rubbish\r\n\r\n");
        $this->ticks();
        self::assertSame(400, $this->answer($s)[0] ?? 0);
        $big = stream_socket_client('unix://' . $this->files->agents());
        self::assertIsResource($big);
        fwrite($big, 'GET /' . str_repeat('a', 8180));
        $this->ticks();
        fwrite($big, str_repeat('a', 100));
        $this->ticks();
        self::assertSame(431, $this->answer($big)[0] ?? 0);
        self::assertNull($this->answer($this->ask($this->ticket(1))), 'and the process still serves');
    }

    public function testTheStateFileAndTheKeyArePrivate(): void
    {
        $this->ask($this->ticket(7));
        clearstatcache();
        self::assertSame(0640, fileperms($this->dir . '/key') & 0777);
        self::assertSame(0640, fileperms($this->files->status(0)) & 0777);
        $st = $this->files->statuses()[0];
        self::assertSame(10, $st['limit']);
        self::assertStringNotContainsString($this->files->key(), (string) file_get_contents($this->files->status(0)));
    }
}
