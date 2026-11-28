<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Rmm;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Exec\ApprovalChain;

/** The approval chain of a script run, as a pure decision table (docs/rmm/EXECUTION_CONTEXTS.md section 5). */
final class ApprovalChainTest extends TestCase
{
    /** @return array<string,array{0:string,1:bool,2:bool,3:bool,4:bool,5:list<string>,6:bool}> mode, flagged, requester final, requester admin, self-approval on => stages, self-approved */
    public static function table(): array
    {
        return [
            'System, technician' => ['chain', false, false, false, false, ['second', 'final'], false],
            'System, technician, self-approval on (only for administrators)' => ['chain', false, false, false, true, ['second', 'final'], false],
            'System, final-approval holder (not an administrator)' => ['chain', false, true, false, true, ['final'], false],
            'System, administrator, self-approval off (default)' => ['chain', false, true, true, false, ['final'], false],
            'System, administrator, self-approval on' => ['chain', false, true, true, true, [], true],
            'System, administrator, self-approval on, flagged script' => ['chain', true, true, true, true, ['second'], true],
            'System, technician, flagged script' => ['chain', true, false, false, false, ['second', 'final'], false],
            'Restricted, default policy' => ['none', false, false, false, false, [], false],
            'Restricted, default policy, flagged script' => ['none', true, false, false, false, ['second'], false],
            'Restricted, policy second' => ['second', false, false, false, false, ['second'], false],
            'Restricted, policy second, administrator with self-approval (no self-approval below the chain)' => ['second', false, true, true, true, ['second'], false],
            'Current User, policy chain, technician' => ['chain', false, false, false, false, ['second', 'final'], false],
        ];
    }

    /** @param list<string> $stages */
    #[DataProvider('table')]
    public function testThePlan(string $mode, bool $flagged, bool $final, bool $admin, bool $self, array $stages, bool $selfApproved): void
    {
        $this->assertSame(['stages' => $stages, 'self_approved' => $selfApproved], ApprovalChain::plan($mode, $flagged, $final, $admin, $self));
    }

    public function testStricterNeverLowers(): void
    {
        $this->assertSame('chain', ApprovalChain::stricter('none', 'chain'));
        $this->assertSame('second', ApprovalChain::stricter('second', 'none'));
        $this->assertSame('chain', ApprovalChain::stricter('none', 'garbage'), 'an unknown mode is the strictest (fail closed)');
        $this->assertSame(['second', 'final'], ApprovalChain::stricterStages(['second'], ['second', 'final']));
        $this->assertSame(['second', 'final'], ApprovalChain::stricterStages(['second', 'final'], ['final']));
        $this->assertSame(['final'], ApprovalChain::stricterStages(['final'], ['second']), 'as many approvals: the one that ends with a final approval');
        $this->assertSame(['final'], ApprovalChain::stricterStages(['second'], ['final']));
    }

    public function testNamesAndValidation(): void
    {
        foreach ([[], ['second'], ['final'], ['second', 'final']] as $st) {
            $this->assertSame($st, ApprovalChain::stagesOf(ApprovalChain::name($st)));
        }
        $this->assertSame(['second'], ApprovalChain::stagesOf('single'), 'a request made before 1.0.0: one approval by someone else');
        $this->assertSame(['second'], ApprovalChain::stagesOf('bogus'));
        $this->assertNull(ApprovalChain::validStages(['final', 'second']));
        $this->assertNull(ApprovalChain::validStages(['second', 'second']));
        $this->assertNull(ApprovalChain::validStages(['admin']));
        $this->assertNull(ApprovalChain::validStages('second'));
        $this->assertSame(['second', 'final'], ApprovalChain::validStages(['second', 'final']));
    }
}
