<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Exec;

/**
 * Which approvals a script run needs before it may run, from the context's policy mode, the run's own triggers and who asks. Pure: no I/O.
 *
 * POLICY MODES (what a context requires): `none` (the requester's permission is enough), `second` (one other person with `rmm.job.approve`), `chain` (a second
 * person, then the FINAL approval of an administrator or a holder of `rmm.script.approve_final`). The System context is always `chain`; Restricted and Current User
 * take the mode of the clients the run reaches (default `none`, see {@see ExecPolicy}).
 *
 * STAGES. `chain` asked for by someone who already has final-approval status (an administrator, or a holder of `rmm.script.approve_final`, for every client
 * reached) needs one approval only, the `final` one, from someone else; asked for by anyone else it needs `second` THEN `final`, from two other, different people.
 * An administrator's own `final` stage is waived only while the instance switch `allow_admin_self_approval` is on (default off); the run is then audited as
 * self-approved. A run's own triggers (a script flagged `requires_approval`, more devices than the bulk threshold) need a second person whatever the context and
 * whoever asks: self-approval never satisfies them.
 *
 * @api
 */
final class ApprovalChain
{
    public const MODE_NONE = 'none';
    public const MODE_SECOND = 'second';
    public const MODE_CHAIN = 'chain';
    public const MODES = [self::MODE_NONE, self::MODE_SECOND, self::MODE_CHAIN];

    public const STAGE_SECOND = 'second';
    public const STAGE_FINAL = 'final';

    /** `rmm_approvals.chain` of a request made before 1.0.0 (one approval by someone else) and of patch and software approvals. */
    public const CHAIN_SINGLE = 'single';

    /**
     * @return array{stages:list<string>,self_approved:bool} the approvals still needed, in order, and whether the requester's own final approval was used
     */
    public static function plan(string $mode, bool $flagged, bool $requesterFinal, bool $requesterAdmin, bool $allowAdminSelfApproval): array
    {
        $stages = match ($mode) {
            self::MODE_CHAIN => $requesterFinal ? [self::STAGE_FINAL] : [self::STAGE_SECOND, self::STAGE_FINAL],
            self::MODE_SECOND => [self::STAGE_SECOND],
            default => [],
        };
        $self = false;
        if ($stages === [self::STAGE_FINAL] && $requesterAdmin && $allowAdminSelfApproval) {
            $stages = [];
            $self = true;
        }
        if ($flagged && $stages === []) {
            $stages = [self::STAGE_SECOND];
        }

        // self_approved: the administrator's own final approval was used (the run may still need a second person for its own triggers)
        return ['stages' => $stages, 'self_approved' => $self];
    }

    /** The stricter of two mode names (`none` < `second` < `chain`); an unknown name counts as `chain` (fail closed). */
    public static function stricter(string $a, string $b): string
    {
        $rank = static fn (string $m): int => match ($m) {
            self::MODE_NONE => 0,
            self::MODE_SECOND => 1,
            default => 2,
        };

        return $rank($a) >= $rank($b) ? ($rank($a) === 2 ? self::MODE_CHAIN : $a) : ($rank($b) === 2 ? self::MODE_CHAIN : $b);
    }

    /**
     * The stricter of two stage lists: more approvals wins; with as many, the one that ends with a final approval wins.
     *
     * @param list<string> $a
     * @param list<string> $b
     * @return list<string>
     */
    public static function stricterStages(array $a, array $b): array
    {
        if (count($a) !== count($b)) {
            return count($a) > count($b) ? $a : $b;
        }

        return in_array(self::STAGE_FINAL, $b, true) && !in_array(self::STAGE_FINAL, $a, true) ? $b : $a;
    }

    /**
     * The name stored in `rmm_approvals.chain`.
     *
     * @param list<string> $stages
     */
    public static function name(array $stages): string
    {
        return $stages === [] ? self::MODE_NONE : implode('_', $stages);
    }

    /**
     * The stages of a stored chain name; `single` (and anything unknown) is one approval by someone else.
     *
     * @return list<string>
     */
    public static function stagesOf(string $name): array
    {
        return match ($name) {
            'second_final' => [self::STAGE_SECOND, self::STAGE_FINAL],
            self::STAGE_FINAL => [self::STAGE_FINAL],
            self::MODE_NONE => [],
            default => [self::STAGE_SECOND],
        };
    }

    /**
     * Validate a frozen stage list read back from a request.
     *
     * @return list<string>|null
     */
    public static function validStages(mixed $stages): ?array
    {
        if (!is_array($stages) || !array_is_list($stages) || count($stages) > 2) {
            return null;
        }
        foreach ($stages as $s) {
            if ($s !== self::STAGE_SECOND && $s !== self::STAGE_FINAL) {
                return null;
            }
        }
        if (count($stages) === 2 && $stages !== [self::STAGE_SECOND, self::STAGE_FINAL]) {
            return null;
        }

        return $stages;
    }
}
