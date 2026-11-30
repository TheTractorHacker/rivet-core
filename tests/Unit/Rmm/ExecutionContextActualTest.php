<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Rmm;

use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Exec\ExecutionContext;

/** Lane B3: the check of a report's `actual_context` against the requested context, and the `actual_user` kept for the audit trail. */
final class ExecutionContextActualTest extends TestCase
{
    public function testOnlyTheRequestedContextIsAccepted(): void
    {
        $ok = static fn (string $req, mixed $rep): array => ExecutionContext::verifyActual($req, $rep);
        $this->assertSame(['ok' => true, 'actual' => null, 'why' => null], $ok('system', null), 'an agent of before 1.0.0: System only, actual unknown');
        $this->assertSame(['ok' => true, 'actual' => null, 'why' => null], $ok('system', ''));
        $this->assertSame(['ok' => true, 'actual' => 'system', 'why' => null], $ok('system', 'system'));
        $this->assertSame(['ok' => true, 'actual' => 'restricted', 'why' => null], $ok('restricted', 'restricted'));
        $this->assertSame(['ok' => true, 'actual' => 'current_user', 'why' => null], $ok('current_user', 'current_user'));
        $this->assertSame(['ok' => false, 'actual' => null, 'why' => 'actual_context_missing'], $ok('restricted', null), 'a non-system job must say');
        $this->assertSame(['ok' => false, 'actual' => null, 'why' => 'actual_context_missing'], $ok('current_user', ''));
        $this->assertSame(['ok' => false, 'actual' => 'system', 'why' => 'actual_context_differs'], $ok('restricted', 'system'), 'never a silent System run');
        $this->assertSame(['ok' => false, 'actual' => 'restricted', 'why' => 'actual_context_differs'], $ok('system', 'restricted'));
        $this->assertSame(['ok' => false, 'actual' => null, 'why' => 'actual_context_invalid'], $ok('system', 'SYSTEM'), 'another spelling is not a context');
        $this->assertSame(['ok' => false, 'actual' => null, 'why' => 'actual_context_invalid'], $ok('restricted', 'admin'));
        $this->assertSame(['ok' => false, 'actual' => null, 'why' => 'actual_context_invalid'], $ok('system', 1));
    }

    public function testTheActualUserIsANameOnly(): void
    {
        $this->assertSame('rivet-restricted', ExecutionContext::actualUser("  rivet-restricted\n"));
        $this->assertSame('DOMAIN\\alice', ExecutionContext::actualUser("DOMAIN\\al\x00ice"));
        $this->assertNull(ExecutionContext::actualUser(''));
        $this->assertNull(ExecutionContext::actualUser("\x01\x02"));
        $this->assertNull(ExecutionContext::actualUser(['root']));
        $this->assertNull(ExecutionContext::actualUser("\xff\xfe"), 'not UTF-8');
        $this->assertSame(ExecutionContext::ACTUAL_USER_MAX, mb_strlen((string) ExecutionContext::actualUser(str_repeat('é', 500))));
    }
}
