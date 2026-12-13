<?php

declare(strict_types=1);

namespace RivetCore\Audit;

use RivetCore\Database\DatabaseInterface;

/**
 * The audit chain start boundary (issue #122). An edition that already holds sealed history in audit_events.prev_hash / row_hash under its
 * own scheme (RivetIT) calls start() once, before Core's AuditChainWriter writes its first row. Rows below the boundary are skipped by
 * AuditChainVerifier (and counted separately, never reported as "ok" silently) and stay verifiable by the edition's own chain code;
 * Core's chain starts at the boundary with the genesis prev_hash.
 *
 * Rules, all enforced here under the lock on the head row:
 *  - it can be set only while Core's chain has not written a row (head_audit_id is NULL): afterwards it would hide Core rows;
 *  - it is write-once: the same value again is a no-op, any other value is refused, so it can never be moved backwards (which would pull
 *    foreign rows into Core's walk) or forwards (which would drop Core rows from it);
 *  - it can be at most MAX(audit_id) + 1, so no row written later can land below it and escape verification.
 * Honest limit: whoever can write the database can edit the column; the verifier then reports the walk as broken (the first walked row's
 * prev_hash is not the genesis value) for any change that exposes or hides a row, but only an off-database anchor proves the history.
 *
 * @api
 */
final class AuditChainBoundary
{
    /** The boundary, or null when Core's chain covers every row (or the column does not exist yet). */
    public static function get(DatabaseInterface $database): ?int
    {
        try {
            $r = $database->fetchOne('SELECT chain_start_id FROM audit_chain_head WHERE id = 1');
        } catch (\Throwable) {
            return null;
        }

        return $r !== null && ($r['chain_start_id'] ?? null) !== null ? (int) $r['chain_start_id'] : null;
    }

    /**
     * Record the boundary. With no argument it is the next audit_id: everything that exists now is sealed history.
     *
     * @return int the boundary now in force
     * @throws \RuntimeException when the rules above forbid it (message names which), or the chain tables / migration 0059 are missing
     */
    public static function start(DatabaseInterface $database, ?int $startId = null): int
    {
        return (int) $database->transaction(static function () use ($database, $startId): int {
            $database->execute('INSERT IGNORE INTO audit_chain_head (id, head_hash) VALUES (1, ?)', [AuditChainHasher::GENESIS]);
            $head = $database->fetchOne('SELECT head_audit_id, chain_start_id FROM audit_chain_head WHERE id = 1 FOR UPDATE');
            if ($head === null) {
                throw new \RuntimeException('audit_chain_head is not readable.');
            }
            $current = ($head['chain_start_id'] ?? null) === null ? null : (int) $head['chain_start_id'];
            if ($current !== null) {
                if ($startId === null || $startId === $current) {
                    return $current;
                }
                throw new \RuntimeException($startId < $current
                    ? "The chain start boundary is #$current and cannot be moved backwards (to #$startId)."
                    : "The chain start boundary is already #$current and cannot be moved (to #$startId).");
            }
            if (($head['head_audit_id'] ?? null) !== null) {
                throw new \RuntimeException('Core\'s chain has already written rows (head #' . (int) $head['head_audit_id'] . '); the start boundary can only be set before the first one.');
            }
            $max = (int) ($database->fetchOne('SELECT COALESCE(MAX(audit_id), 0) AS m FROM audit_events')['m'] ?? 0);
            $startId ??= $max + 1;
            if ($startId < 1 || $startId > $max + 1) {
                throw new \RuntimeException("The chain start boundary must be between 1 and #" . ($max + 1) . " (the next audit_id), got #$startId.");
            }
            $above = (int) ($database->fetchOne('SELECT COUNT(*) AS c FROM audit_events WHERE audit_id >= ? AND row_hash IS NOT NULL', [$startId])['c'] ?? 0);
            if ($above > 0) {
                throw new \RuntimeException("$above row(s) at or above #$startId already carry a hash that is not Core's; the boundary must lie above all sealed history.");
            }
            $database->execute('UPDATE audit_chain_head SET chain_start_id = ?, updated_at = NOW() WHERE id = 1', [$startId]);

            return $startId;
        });
    }
}
