<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Rmm;

use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Crypto\CanonicalJson;
use RivetCore\Rmm\Crypto\Signer;
use RivetCore\Rmm\Exec\ExecutionContext;
use RivetCore\Rmm\Job\JobService;
use RivetCore\Rmm\Job\JobTypeRegistry;

/**
 * The signed job object and the execution context (1.0.0): a System job is byte for byte (and signature for signature) the legacy object; a Restricted or Current
 * User job carries `execution_context` (and `user_session`) as SIGNED members, so removing or changing them breaks the signature.
 */
final class JobContextSigningTest extends TestCase
{
    private string $sec = '';
    private string $pub = '';

    protected function setUp(): void
    {
        [$this->pub, $this->sec] = Signer::keypairFromSeed(hash('sha256', 'RivetIT-agent-TEST-seed', true));
    }

    /** @return array<string,mixed> */
    private static function row(array $over = []): array
    {
        return $over + ['job_id' => 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', 'device_id' => 7, 'type' => 'powershell', 'script' => 'Get-Date', 'params_json' => '{"A":1}',
            'timeout_s' => 60, 'max_output_bytes' => 65536, 'issued_at' => '2026-11-28 12:00:00', 'expires_at' => '2026-11-28 13:00:00'];
    }

    /** What the code before execution contexts produced, spelled out independently. @return array<string,mixed> */
    private function legacy(array $row, int $attempt): array
    {
        $obj = ['job_id' => $row['job_id'], 'device_id' => (int) $row['device_id'], 'attempt' => $attempt, 'type' => $row['type'], 'script' => $row['script'],
            'params' => json_decode((string) $row['params_json']), 'timeout_s' => (int) $row['timeout_s'], 'max_output_bytes' => (int) $row['max_output_bytes'],
            'issued_at' => '2026-11-28T12:00:00Z', 'expires_at' => '2026-11-28T13:00:00Z'];
        $obj['signature'] = Signer::sign(CanonicalJson::encode($obj), $this->sec);

        return $obj;
    }

    public function testASystemJobIsByteIdenticalToTheLegacyObject(): void
    {
        foreach ([self::row(), self::row(['execution_context_requested' => 'system', 'user_session' => null, 'execution_context_actual' => null, 'context_reason' => null]),
            self::row(['execution_context_requested' => '', 'user_session' => 'ignored'])] as $row) {
            $got = JobService::jobObject($row, 2, $this->sec);
            $want = $this->legacy($row, 2);
            $this->assertSame(json_encode($want), json_encode($got), 'same members, same order, same signature');
            $this->assertArrayNotHasKey('execution_context', $got);
            $this->assertArrayNotHasKey('user_session', $got);
        }
    }

    public function testARestrictedJobSignsItsContext(): void
    {
        $o = JobService::jobObject(self::row(['execution_context_requested' => 'restricted', 'user_session' => 'alice']), 1, $this->sec);
        $this->assertSame('restricted', $o['execution_context']);
        $this->assertArrayNotHasKey('user_session', $o, 'a session selector means nothing outside current_user and is never sent');
        $sig = $o['signature'];
        unset($o['signature']);
        $this->assertTrue(Signer::verify(Signer::jobMessage($o), $sig, $this->pub));

        // Downgrade attempts: dropping the member or rewriting it to system breaks the signature.
        $dropped = $o;
        unset($dropped['execution_context']);
        $this->assertFalse(Signer::verify(Signer::jobMessage($dropped), $sig, $this->pub));
        $system = ['execution_context' => 'system'] + $o;
        $this->assertFalse(Signer::verify(Signer::jobMessage($system), $sig, $this->pub));
    }

    public function testACurrentUserJobSignsItsSession(): void
    {
        $o = JobService::jobObject(self::row(['execution_context_requested' => 'current_user', 'user_session' => 'CORP\\alice']), 1, $this->sec);
        $this->assertSame(['current_user', 'CORP\\alice'], [$o['execution_context'], $o['user_session']]);
        $sig = $o['signature'];
        unset($o['signature']);
        $this->assertTrue(Signer::verify(Signer::jobMessage($o), $sig, $this->pub));
        $other = ['user_session' => 'bob'] + $o;
        $this->assertFalse(Signer::verify(Signer::jobMessage($other), $sig, $this->pub), 'the session cannot be re-pointed');

        $console = JobService::jobObject(self::row(['execution_context_requested' => 'current_user', 'user_session' => null]), 1, $this->sec);
        $this->assertArrayNotHasKey('user_session', $console, 'no selector = the single active console user: the member is left out');
    }

    public function testAnUnknownStoredContextIsSignedAsItIsNeverAsSystem(): void
    {
        // A row edited in the database: the object carries the value as it is (a current agent refuses it); offer() fails such a row before it gets here.
        $o = JobService::jobObject(self::row(['execution_context_requested' => 'sandbox']), 1, $this->sec);
        $this->assertSame('sandbox', $o['execution_context']);
    }

    public function testOnlyTheScriptTypesTakeAnotherContext(): void
    {
        $r = JobTypeRegistry::withDefaults();
        foreach (['powershell', 'shell', 'python'] as $t) {
            $this->assertSame(ExecutionContext::ALL, $r->get($t)?->contexts, $t);
        }
        foreach ($r->types() as $t) {
            if (!in_array($t, ['powershell', 'shell', 'python'], true)) {
                $this->assertSame(['system'], $r->get($t)?->contexts, $t);
            }
        }
    }

    public function testTheVocabulary(): void
    {
        $this->assertSame(['system', 'restricted', 'current_user'], ExecutionContext::ALL);
        $this->assertSame(['restricted' => 'exec:restricted', 'current_user' => 'exec:current_user'], ExecutionContext::CAPABILITIES);
        $this->assertTrue(ExecutionContext::deviceSupports([], 'system'));
        $this->assertFalse(ExecutionContext::deviceSupports([], 'restricted'), 'strict: an agent that announced nothing is never assumed to have it');
        $this->assertFalse(ExecutionContext::deviceSupports(['job:powershell', 'exec:current_user'], 'restricted'));
        $this->assertTrue(ExecutionContext::deviceSupports(['exec:restricted'], 'restricted'));
        $this->assertFalse(ExecutionContext::deviceSupports(['exec:sandbox'], 'sandbox'));
        $this->assertSame(['system', null], ExecutionContext::fromInput(null));
        $this->assertSame(['restricted', null], ExecutionContext::fromInput(null, 'restricted'));
        $this->assertNull(ExecutionContext::fromInput('SYSTEM')[0], 'case-sensitive');
        $this->assertNull(ExecutionContext::fromInput(['system'])[0]);
        $this->assertSame([null, null], ExecutionContext::sessionFromInput('', 'current_user'));
        $this->assertSame(['CORP\\alice', null], ExecutionContext::sessionFromInput('CORP\\alice', 'current_user'));
        $this->assertNotNull(ExecutionContext::sessionFromInput('alice', 'restricted')[1]);
        $this->assertNotNull(ExecutionContext::sessionFromInput("a\nb", 'current_user')[1]);
        $this->assertNotNull(ExecutionContext::sessionFromInput('"x"', 'current_user')[1]);
        $this->assertNotNull(ExecutionContext::sessionFromInput(str_repeat('a', 65), 'current_user')[1]);
        $this->assertSame('system', ExecutionContext::ofRow([]));
        $this->assertSame('system', ExecutionContext::ofRow(['execution_context' => null]));
        $this->assertSame('weird', ExecutionContext::ofRow(['execution_context' => 'weird']), 'fail closed: never read as system');
    }
}
