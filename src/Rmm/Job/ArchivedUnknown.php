<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Job;

use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Support\Sql;

/**
 * A scheduler that cannot find out which clients are archived queues nothing for anybody. That must be seen: one audit line when the state begins, not one per pass. The state is
 * a row of `rmm_scheduler_watch` (row 1 is the script scheduler's own) with the time it began; the next pass that works removes it.
 *
 * @internal
 */
final class ArchivedUnknown
{
    public const SCRIPTS = 2;
    public const PATCHING = 3;
    public const SOFTWARE = 4;

    private const WHAT = [self::SCRIPTS => 'Script schedules are', self::PATCHING => 'Automatic updates are', self::SOFTWARE => 'Software deployment is'];

    /**
     * The start of a sentence: "Script schedules are".
     *
     * @param self::SCRIPTS|self::PATCHING|self::SOFTWARE $row
     */
    public static function what(int $row): string
    {
        return self::WHAT[$row];
    }

    /** @param self::SCRIPTS|self::PATCHING|self::SOFTWARE $row */
    public static function begin(Sql $sql, ?RmmAuditInterface $audit, int $row, \Throwable $why, string $clientLabel = 'client'): void
    {
        error_log('rmm ' . self::WHAT[$row] . ' stopped (archived clients unknown): ' . get_class($why));   // the class only: a database message may quote values
        if ($audit === null) {
            return;
        }
        try {
            if ($sql->run('INSERT IGNORE INTO rmm_scheduler_watch (id, last_pass_at) VALUES (?, ?)', [$row, $sql->utcNow()]) !== 1) {
                return;   // noted already
            }
            try {
                $audit->record('Archived Clients Unknown', self::WHAT[$row] . ($clientLabel === 'client' ? ' stopped for ALL clients: it cannot be determined which clients are archived ('
                    : " stopped for EVERY $clientLabel: it cannot be determined which $clientLabel is archived (") . get_class($why) . '). '
                    . 'Every pass tries again; the server\'s error log names each failure.', 0, 0);
            } catch (\Throwable $e) {
                self::end($sql, $row);   // the next pass tells

                throw $e;
            }
        } catch (\Throwable $e) {
            error_log('rmm archived clients unknown (audit): ' . get_class($e));   // for example before migration 0083: the counter still shows it
        }
    }

    /** @param self::SCRIPTS|self::PATCHING|self::SOFTWARE $row */
    public static function end(Sql $sql, int $row): void
    {
        try {
            $sql->run('DELETE FROM rmm_scheduler_watch WHERE id = ?', [$row]);
        } catch (\Throwable) {
            // no table yet, so nothing was noted
        }
    }
}
