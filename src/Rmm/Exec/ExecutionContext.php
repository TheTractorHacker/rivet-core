<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Exec;

use RivetCore\Rmm\Authz\RmmAbility;

/**
 * The execution context of a script job: WHO the agent runs it as on the device.
 *
 *  - `system`: the agent's own identity (Local SYSTEM on Windows, root on Linux). The default, and the only context before 1.0.0 (every legacy job, script
 *    version, schedule and approval is `system`).
 *  - `restricted`: one fixed, non-administrative local account the agent creates on the device (`rivet-restricted` on Linux).
 *  - `current_user`: the interactive user of the device; `user_session` selects one when several are logged on ("" = the single active console user).
 *
 * THE CONTRACT (docs/rmm/EXECUTION_CONTEXTS.md). A job's context is part of the SIGNED job object only when it is not `system`, so every legacy job keeps its
 * exact bytes and signature. A non-system job is only ever queued for, and offered to, a device whose agent ANNOUNCED the strict capability of that context
 * (`exec:restricted`, `exec:current_user`); an agent that announced nothing is never assumed to have it (unlike the lenient `job:<type>` rule), and a
 * non-system request is never turned into a system one.
 *
 * @api
 */
final class ExecutionContext
{
    public const SYSTEM = 'system';
    public const RESTRICTED = 'restricted';
    public const CURRENT_USER = 'current_user';
    /** Every context, in increasing order of how little the job may do on the device. */
    public const ALL = [self::SYSTEM, self::RESTRICTED, self::CURRENT_USER];

    /** The capability an agent announces at check-in (`capabilities`) when it can run a job in that context. Strict: never assumed. */
    public const CAPABILITIES = [self::RESTRICTED => 'exec:restricted', self::CURRENT_USER => 'exec:current_user'];

    /** The ability a technician needs, besides the run grant of the job itself (`rmm.job.run_saved` or `rmm.job.run_script`), to run a script in a context. */
    public const ABILITIES = [self::SYSTEM => RmmAbility::SCRIPT_RUN_SYSTEM, self::RESTRICTED => RmmAbility::SCRIPT_RUN_RESTRICTED, self::CURRENT_USER => RmmAbility::SCRIPT_RUN_CURRENT_USER];

    /** What `endpoint_agent_jobs.run_as` shows for a job of each context (the column predates contexts; legacy rows say `SYSTEM`). */
    public const RUN_AS = [self::SYSTEM => 'SYSTEM', self::RESTRICTED => 'RESTRICTED', self::CURRENT_USER => 'CURRENT_USER'];

    /** A `user_session` selector: a user name (optionally DOMAIN\name or name@domain) or a session id; at most 64 characters, no control characters or quotes. */
    public const USER_SESSION_RE = '/^[\p{L}\p{N} ._@\\\\$-]{1,64}$/uD';

    public static function valid(mixed $context): bool
    {
        return is_string($context) && in_array($context, self::ALL, true);
    }

    /**
     * The context a caller asked for: null or absent means `$default` (the script version's default, or `system`); anything else must be one of {@see ALL}.
     *
     * @return array{0:?string,1:?string} [context, error]
     */
    public static function fromInput(mixed $value, string $default = self::SYSTEM): array
    {
        if ($value === null || $value === '') {
            return [self::valid($default) ? $default : self::SYSTEM, null];
        }
        if (!self::valid($value)) {
            return [null, 'execution_context must be one of: ' . implode(', ', self::ALL) . '.'];
        }

        /** @var string $value */
        return [$value, null];
    }

    /**
     * The session selector of a `current_user` job: null or "" for the single active console user. Refused for any other context (it would mean nothing).
     *
     * @return array{0:?string,1:?string} [selector or null, error]
     */
    public static function sessionFromInput(mixed $value, string $context): array
    {
        if ($value === null || $value === '') {
            return [null, null];
        }
        if ($context !== self::CURRENT_USER) {
            return [null, 'user_session is only used with the current_user execution context.'];
        }
        if (!is_string($value) || preg_match(self::USER_SESSION_RE, $value) !== 1) {
            return [null, 'user_session is a user name or session id of at most 64 characters (letters, digits, space, . _ @ \\ $ -).'];
        }

        return [$value, null];
    }

    /** The capability a device must have announced for the context, or null for `system` (every agent runs it). */
    public static function capability(string $context): ?string
    {
        return self::CAPABILITIES[$context] ?? null;
    }

    /** @param list<string> $announced the capabilities the device announced */
    public static function deviceSupports(array $announced, string $context): bool
    {
        if ($context === self::SYSTEM) {
            return true;
        }
        $cap = self::capability($context);

        return $cap !== null && in_array($cap, $announced, true);
    }

    /** The ability of the context (an unknown context has none: the caller must refuse). */
    public static function ability(string $context): ?string
    {
        return self::ABILITIES[$context] ?? null;
    }

    /** A user-facing name: "System", "Restricted", "Current User". */
    public static function label(string $context): string
    {
        return match ($context) {
            self::SYSTEM => 'System',
            self::RESTRICTED => 'Restricted',
            self::CURRENT_USER => 'Current User',
            default => 'unknown',
        };
    }

    /**
     * The context stored on a row (`execution_context_requested`, `execution_context`): a missing or empty value is a legacy row, which is `system`; any other
     * value is returned as it is so the caller can refuse it (fail closed: an unknown value is never read as `system`).
     *
     * @param array<string,mixed> $row
     */
    public static function ofRow(array $row, string $column = 'execution_context'): string
    {
        $v = $row[$column] ?? null;

        return $v === null || $v === '' ? self::SYSTEM : (string) $v;
    }

    // ------------------------------------------------------------------ what the agent reports it actually ran (1.0.0, PROTOCOL.md 3.3)

    /**
     * The final report states that mean the job was started on the device. With one of them the agent's report carries `actual_context` (the context the job
     * really ran in) and, optionally, `actual_user` (the account name), `actual_user_id` (uid / SID) and `actual_session` (the user session); a non-system
     * job's report MUST carry `actual_context`. `running` and `refused` reports ignore them (a refusal executed nothing; its `reason` is what counts).
     */
    public const ACTUAL_REPORT_STATES = ['succeeded', 'failed', 'timed_out', 'cancelled'];

    /** The longest `actual_user` kept (characters, after control characters are dropped). */
    public const ACTUAL_USER_MAX = 128;

    /** `context_reason` of a job the agent ran in another context than the one requested (stored with reason `context_mismatch`). */
    public const ACTUAL_DIFFERS = 'actual_context_differs';
    /** `context_reason` of a non-system job whose report did not say which context it ran in. */
    public const ACTUAL_MISSING = 'actual_context_missing';
    /** `context_reason` of a report whose `actual_context` is not one of {@see ALL}. */
    public const ACTUAL_INVALID = 'actual_context_invalid';

    /**
     * Checks the `actual_context` of a final report against the context the job was queued for. A report that does not say is accepted only for a `system`
     * job (an agent before 1.0.0, which can run nothing else; the actual context then stays unknown, null); anything that differs, is not a context or is missing
     * for a non-system job is a mismatch (`ok` false, `why` one of {@see ACTUAL_DIFFERS}, {@see ACTUAL_MISSING}, {@see ACTUAL_INVALID}): the server records the job as
     * failed with reason `context_mismatch`, never as the result the agent reported.
     *
     * @return array{ok:bool,actual:?string,why:?string} `actual`: the valid context reported (also when it differs), or null
     */
    public static function verifyActual(string $requested, mixed $reported): array
    {
        if ($reported === null || $reported === '') {
            return $requested === self::SYSTEM ? ['ok' => true, 'actual' => null, 'why' => null] : ['ok' => false, 'actual' => null, 'why' => self::ACTUAL_MISSING];
        }
        if (!self::valid($reported)) {
            return ['ok' => false, 'actual' => null, 'why' => self::ACTUAL_INVALID];
        }

        /** @var string $reported */
        return $reported === $requested ? ['ok' => true, 'actual' => $reported, 'why' => null] : ['ok' => false, 'actual' => $reported, 'why' => self::ACTUAL_DIFFERS];
    }

    /**
     * The `actual_user` of a report as it is kept (also its `actual_user_id` and `actual_session`): control characters dropped, trimmed, at most
     * {@see ACTUAL_USER_MAX} characters; null when empty or not text.
     */
    public static function actualUser(mixed $value): ?string
    {
        if (!is_string($value) || !mb_check_encoding($value, 'UTF-8')) {
            return null;
        }
        $v = trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', '', $value));

        return $v === '' ? null : mb_substr($v, 0, self::ACTUAL_USER_MAX);
    }
}
