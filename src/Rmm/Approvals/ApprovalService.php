<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Approvals;

use RivetCore\Rmm\Crypto\CanonicalJson;
use RivetCore\Rmm\Exec\ApprovalChain;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;

/**
 * Two-person approval (table rmm_approvals). A request freezes WHAT will run (the script, its version and body hash, the parameters, the target,
 * the timeout) as canonical JSON with its SHA-256; a second user decides it. The states are `pending_approval`, `approved`, `rejected`,
 * `cancelled` and `expired`; a request lapses after the `approval_expiry_h` limit. The requester can never decide their own request, and a
 * decision is made exactly once (the transition is a conditional UPDATE, so two approvers cannot both win).
 *
 * This class owns the state machine; deciding who may decide, running what was approved and the audit lines are the caller's
 * ({@see \RivetCore\Rmm\Technician\ScriptActions}).
 *
 * APPROVAL CHAIN (1.0.0, {@see ApprovalChain}). A script run can need more than one approval: a `second` one, then a `final` one. The request freezes its
 * execution context and its chain (in `request_json`, so in the hash) and the row keeps a copy (`execution_context`, `chain`) for lists; {@see decideStep()} records
 * ONE stage at a time under the row lock, refuses the requester and anyone who already approved an earlier stage, and moves the request to `approved` only when
 * the last stage is approved (a rejection at any stage ends it). Every step is kept in `steps_json` (who, which stage, when, the decision).
 *
 * @api
 */
final class ApprovalService
{
    public const PENDING = 'pending_approval';
    public const APPROVED = 'approved';
    public const REJECTED = 'rejected';
    public const CANCELLED = 'cancelled';
    public const EXPIRED = 'expired';

    public function __construct(private readonly Sql $sql, private readonly RmmSettings $settings)
    {
    }

    /**
     * @param 'run'|'schedule'|'patch'|'software'|'adhoc' $kind
     * @param array<string,mixed> $request what will run; frozen
     * @param array{execution_context?:string,chain?:string} $exec 1.0.0: the copy of the request's context and chain for the row (the frozen values are the ones
     *        inside `$request`); empty for patch and software requests, which keep the `single` chain
     * @return array<string,mixed>
     */
    public function request(string $kind, array $request, string $summary, int $deviceCount, ?int $scriptId, ?int $scriptVersion, int $userId, array $exec = []): array
    {
        $json = CanonicalJson::encode($request);
        $now = $this->sql->time();
        $expiry = (int) $this->settings->limits()['approval_expiry_h'] * 3600;
        $values = [$kind, self::PENDING, mb_substr($summary, 0, 300), $json, hash('sha256', $json), $deviceCount, $scriptId, $scriptVersion, $userId, gmdate('Y-m-d H:i:s', $now), gmdate('Y-m-d H:i:s', $now + $expiry)];
        if ($exec === []) {
            $id = $this->sql->insert('INSERT INTO rmm_approvals (kind, state, summary, request_json, request_sha256, device_count, script_id, script_version, requested_by, requested_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', $values);
        } else {
            $id = $this->sql->insert('INSERT INTO rmm_approvals (kind, state, summary, request_json, request_sha256, device_count, script_id, script_version, requested_by, requested_at, expires_at,
                execution_context, chain) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [...$values, $exec['execution_context'] ?? 'system', $exec['chain'] ?? ApprovalChain::CHAIN_SINGLE]);
        }

        return $this->get($id) ?? [];
    }

    /** @return array<string,mixed>|null */
    public function get(int $approvalId): ?array
    {
        $r = $this->sql->one('SELECT * FROM rmm_approvals WHERE approval_id = ?', [$approvalId]);

        return $r === null ? null : self::row($r);
    }

    /**
     * The frozen request of an approval, after checking that it still matches its recorded hash (an edit in the database is refused).
     *
     * @return array<string,mixed>|null
     */
    public function requestOf(int $approvalId): ?array
    {
        $r = $this->sql->one('SELECT request_json, request_sha256 FROM rmm_approvals WHERE approval_id = ?', [$approvalId]);
        if ($r === null || !hash_equals((string) $r['request_sha256'], hash('sha256', (string) $r['request_json']))) {
            return null;
        }
        $d = json_decode((string) $r['request_json'], true);

        /** @var array<string,mixed>|null $out */
        $out = is_array($d) ? $d : null;

        return $out;
    }

    /**
     * @param array{state?:string,kind?:string,requested_by?:int,limit?:int,offset?:int} $f
     * @return array{items:list<array<string,mixed>>,total:int}
     */
    public function all(array $f = []): array
    {
        $where = [];
        $p = [];
        foreach (['state', 'kind'] as $k) {
            if (!empty($f[$k])) {
                $where[] = "$k = ?";
                $p[] = (string) $f[$k];
            }
        }
        if (!empty($f['requested_by'])) {
            $where[] = 'requested_by = ?';
            $p[] = (int) $f['requested_by'];
        }
        $w = $where === [] ? '' : ' WHERE ' . implode(' AND ', $where);
        $limit = max(1, min(200, (int) ($f['limit'] ?? 50)));
        $offset = max(0, (int) ($f['offset'] ?? 0));
        $items = [];
        foreach ($this->sql->all("SELECT * FROM rmm_approvals$w ORDER BY approval_id DESC LIMIT $limit OFFSET $offset", $p) as $r) {
            $items[] = self::row($r);
        }

        return ['items' => $items, 'total' => (int) $this->sql->val("SELECT COUNT(*) FROM rmm_approvals$w", $p)];
    }

    /**
     * Approve or reject. The row is returned in its new state on success.
     *
     * @return array{ok:bool,code?:string,error?:string,approval?:array<string,mixed>}
     */
    public function decide(int $approvalId, int $deciderId, bool $approve, string $note = ''): array
    {
        return $this->sql->transaction(function () use ($approvalId, $deciderId, $approve, $note): array {
            $r = $this->sql->one('SELECT * FROM rmm_approvals WHERE approval_id = ? FOR UPDATE', [$approvalId]);
            if ($r === null) {
                return ['ok' => false, 'code' => 'not_found', 'error' => 'Approval not found.'];
            }
            if ($r['state'] !== self::PENDING) {
                return ['ok' => false, 'code' => 'conflict', 'error' => 'That request was already ' . str_replace('_', ' ', (string) $r['state']) . '.'];
            }
            if ((string) $r['expires_at'] <= $this->sql->utcNow()) {
                $this->sql->run('UPDATE rmm_approvals SET state = ?, decided_at = ? WHERE approval_id = ?', [self::EXPIRED, $this->sql->utcNow(), $approvalId]);

                return ['ok' => false, 'code' => 'expired', 'error' => 'That request has expired. Ask for it again.'];
            }
            if ((int) $r['requested_by'] === $deciderId) {
                return ['ok' => false, 'code' => 'own_request', 'error' => 'A request must be approved by someone other than the person who made it.'];
            }
            $this->sql->run('UPDATE rmm_approvals SET state = ?, decided_by = ?, decided_at = ?, decision_note = ? WHERE approval_id = ? AND state = ?',
                [$approve ? self::APPROVED : self::REJECTED, $deciderId, $this->sql->utcNow(), mb_substr($note, 0, 300), $approvalId, self::PENDING]);

            return ['ok' => true, 'approval' => $this->get($approvalId) ?? []];
        });
    }

    /**
     * Decide ONE stage of a request's approval chain (1.0.0). `$expectedStage` is the number of approvals the caller saw (the index of the stage being decided):
     * if another approver got there first the call is refused (`conflict`) instead of recording this person against the wrong stage. The requester, and anyone
     * who already approved an earlier stage of the same request, is refused. A rejection ends the request at any stage; an approval of the last of
     * `$requiredStages` approves it, an earlier one only moves it to the next stage (it stays pending).
     *
     * @return array{ok:bool,code?:string,error?:string,final?:bool,approval?:array<string,mixed>}
     */
    public function decideStep(int $approvalId, int $deciderId, bool $approve, string $note, int $expectedStage, string $stageName, int $requiredStages): array
    {
        return $this->sql->transaction(function () use ($approvalId, $deciderId, $approve, $note, $expectedStage, $stageName, $requiredStages): array {
            $r = $this->sql->one('SELECT * FROM rmm_approvals WHERE approval_id = ? FOR UPDATE', [$approvalId]);
            if ($r === null) {
                return ['ok' => false, 'code' => 'not_found', 'error' => 'Approval not found.'];
            }
            if ($r['state'] !== self::PENDING) {
                return ['ok' => false, 'code' => 'conflict', 'error' => 'That request was already ' . str_replace('_', ' ', (string) $r['state']) . '.'];
            }
            $now = $this->sql->utcNow();
            if ((string) $r['expires_at'] <= $now) {
                $this->sql->run('UPDATE rmm_approvals SET state = ?, decided_at = ? WHERE approval_id = ?', [self::EXPIRED, $now, $approvalId]);

                return ['ok' => false, 'code' => 'expired', 'error' => 'That request has expired. Ask for it again.'];
            }
            if ((int) $r['requested_by'] === $deciderId) {
                return ['ok' => false, 'code' => 'own_request', 'error' => 'A request must be approved by someone other than the person who made it.'];
            }
            $stage = (int) ($r['stage'] ?? 0);
            if ($stage !== $expectedStage || $requiredStages < 1 || $stage >= $requiredStages) {
                return ['ok' => false, 'code' => 'conflict', 'error' => 'That request moved on while you were looking at it. Reload it.'];
            }
            $steps = self::decodeSteps($r['steps_json'] ?? null);
            foreach ($steps as $st) {
                if ((int) $st['by'] === $deciderId) {
                    return ['ok' => false, 'code' => 'own_stage', 'error' => 'You already approved an earlier stage of this request: the next approval must come from someone else.'];
                }
            }
            $steps[] = ['stage' => $stageName, 'by' => $deciderId, 'at' => Sql::iso($now), 'decision' => $approve ? 'approve' : 'reject'];
            $json = (string) json_encode($steps);
            $final = !$approve || $stage + 1 >= $requiredStages;
            if ($final) {
                $this->sql->run('UPDATE rmm_approvals SET state = ?, decided_by = ?, decided_at = ?, decision_note = ?, stage = ?, steps_json = ? WHERE approval_id = ? AND state = ?',
                    [$approve ? self::APPROVED : self::REJECTED, $deciderId, $now, mb_substr($note, 0, 300), $approve ? $stage + 1 : $stage, $json, $approvalId, self::PENDING]);
            } else {
                $this->sql->run('UPDATE rmm_approvals SET stage = ?, steps_json = ? WHERE approval_id = ? AND state = ?', [$stage + 1, $json, $approvalId, self::PENDING]);
            }

            return ['ok' => true, 'final' => $final, 'approval' => $this->get($approvalId) ?? []];
        });
    }

    /**
     * @return list<array{stage:string,by:int,at:?string,decision:string}>
     */
    private static function decodeSteps(mixed $json): array
    {
        $d = is_string($json) && $json !== '' ? json_decode($json, true) : [];
        $out = [];
        foreach (is_array($d) ? $d : [] as $st) {
            if (is_array($st) && isset($st['by'])) {
                $out[] = ['stage' => (string) ($st['stage'] ?? ''), 'by' => (int) $st['by'], 'at' => is_string($st['at'] ?? null) ? $st['at'] : null, 'decision' => (string) ($st['decision'] ?? '')];
            }
        }

        return $out;
    }

    /** The requester (or an administrator, the caller decides) withdraws a pending request. */
    public function cancel(int $approvalId, int $userId): bool
    {
        return $this->sql->run('UPDATE rmm_approvals SET state = ?, decided_by = ?, decided_at = ? WHERE approval_id = ? AND state = ?',
            [self::CANCELLED, $userId, $this->sql->utcNow(), $approvalId, self::PENDING]) === 1;
    }

    /**
     * Record what an approved request did (devices reached, jobs created, errors).
     *
     * @param array<string,mixed> $result
     */
    public function recordResult(int $approvalId, array $result): void
    {
        $this->sql->run('UPDATE rmm_approvals SET result_json = ? WHERE approval_id = ?', [(string) json_encode($result), $approvalId]);
    }

    /**
     * Mark pending requests past their expiry as expired.
     *
     * @return list<array<string,mixed>> the requests that just lapsed
     */
    public function expireDue(): array
    {
        $now = $this->sql->utcNow();
        $due = $this->sql->all('SELECT * FROM rmm_approvals WHERE state = ? AND expires_at <= ? ORDER BY approval_id LIMIT 200', [self::PENDING, $now]);
        $out = [];
        foreach ($due as $r) {
            if ($this->sql->run('UPDATE rmm_approvals SET state = ?, decided_at = ? WHERE approval_id = ? AND state = ?', [self::EXPIRED, $now, $r['approval_id'], self::PENDING]) === 1) {
                $out[] = self::row($r) + ['state' => self::EXPIRED];
            }
        }

        return $out;
    }

    /** Remove decided requests older than `$days` days. */
    public function prune(int $days): int
    {
        return $this->sql->run('DELETE FROM rmm_approvals WHERE state <> ? AND requested_at < ?', [self::PENDING, $this->sql->utcAt(-$days * 86400)]);
    }

    /**
     * @param array<string,mixed> $r
     * @return array<string,mixed>
     */
    private static function row(array $r): array
    {
        $res = is_string($r['result_json'] ?? null) ? json_decode($r['result_json'], true) : null;

        $chain = (string) ($r['chain'] ?? ApprovalChain::CHAIN_SINGLE);
        $stages = ApprovalChain::stagesOf($chain);
        $stage = (int) ($r['stage'] ?? 0);

        return ['approval_id' => (int) $r['approval_id'], 'kind' => (string) $r['kind'], 'state' => (string) $r['state'], 'summary' => (string) $r['summary'], 'device_count' => (int) $r['device_count'],
            'script_id' => $r['script_id'] === null ? null : (int) $r['script_id'], 'script_version' => $r['script_version'] === null ? null : (int) $r['script_version'],
            'requested_by' => (int) $r['requested_by'], 'requested_at' => Sql::iso((string) $r['requested_at']), 'expires_at' => Sql::iso((string) $r['expires_at']),
            'decided_by' => $r['decided_by'] === null ? null : (int) $r['decided_by'], 'decided_at' => Sql::iso($r['decided_at'] === null ? null : (string) $r['decided_at']),
            'decision_note' => (string) $r['decision_note'], 'result' => is_array($res) ? $res : null,
            // 1.0.0: the execution context, the approval chain (`single` for a request made before it, and for patch and software requests), the approvals collected
            // and who gave them, and the stage that is next while the request is pending
            'execution_context' => (string) ($r['execution_context'] ?? 'system'), 'chain' => $chain, 'stage' => $stage, 'steps' => self::decodeSteps($r['steps_json'] ?? null),
            'next_stage' => (string) $r['state'] === self::PENDING ? ($stages[$stage] ?? null) : null];
    }
}
