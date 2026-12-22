<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Scripts;

use RivetCore\Rmm\Support\Sql;

/**
 * Was a silence one computer that was off, or an outage between the fleet and the server that the scheduler cannot see (web server, certificate, firewall, internet)?
 * Asked only for a start whose sole evidence is the silence.
 *
 * An outage looks like this: the computers that were there fall silent within minutes of each other and come back within minutes of each other. So: of the computers
 * the server heard when the silence began, how many fell silent then too, and how many of those came back together with this one? When that is at least
 * {@see MIN_DEVICES} computers and at least half, it is taken for an outage. Three, because two computers are often switched on together; half, because an outage that
 * reaches fewer still leaves each computer's own backlog as proof ({@see DeviceStart}). An agent retries at most every 15 minutes, so the return is known for certain
 * only {@see RETURN_S} after the first one: until then a start waits, but only when enough computers did fall silent together.
 *
 * @internal
 */
final class FleetSilence
{
    public const OK = 'ok';
    public const WAIT = 'wait';
    public const OUTAGE = 'outage';
    public const MIN_DEVICES = 3;
    public const RETURN_S = 1200;

    /** @var array<string,array{0:int,1:int,2:int}> */
    private array $seen = [];

    public function __construct(private readonly Sql $sql)
    {
    }

    /** @return self::OK|self::WAIT|self::OUTAGE */
    public function verdict(int $from, int $back, int $gapMin, int $now): string
    {
        // Rounded to 100 seconds, so the computers of one outage share one question.
        [$from, $back] = [intdiv($from, 100) * 100, intdiv($back, 100) * 100];
        $third = intdiv(max(1, $back - $from), 3);
        $key = "$from:$back:$gapMin";
        [$there, $silent, $returned] = $this->seen[$key] ??= $this->count($from, min(intdiv($gapMin * 2, 3), $third), $back - min(self::RETURN_S, $third), $back + self::RETURN_S, $gapMin);
        $large = static fn (int $n): bool => $n >= self::MIN_DEVICES && $n * 2 >= $there;
        if ($large($returned)) {
            return self::OUTAGE;
        }

        return $large($silent) && $now < $back + self::RETURN_S ? self::WAIT : self::OK;
    }

    /** @return array{0:int,1:int,2:int} computers heard when the silence began, those not heard after it began, and those of them heard again around the return */
    private function count(int $from, int $around, int $backFrom, int $backUntil, int $gapMin): array
    {
        $at = static fn (int $t): string => gmdate('Y-m-d H:i:s', $t);
        $heard = 'SELECT DISTINCT device_id FROM endpoint_agent_checkins WHERE received_at';
        $r = $this->sql->one("SELECT COUNT(*) AS there, COALESCE(SUM(m.device_id IS NULL), 0) AS silent, COALESCE(SUM(m.device_id IS NULL AND b.device_id IS NOT NULL), 0) AS returned
            FROM ($heard BETWEEN ? AND ?) t LEFT JOIN ($heard > ? AND received_at < ?) m ON m.device_id = t.device_id LEFT JOIN ($heard BETWEEN ? AND ?) b ON b.device_id = t.device_id",
            [$at($from - $around), $at($from + $around), $at($from + $around), $at(min($from + $around + $gapMin, $backFrom)), $at($backFrom), $at($backUntil)]) ?? [];

        return [(int) ($r['there'] ?? 0), (int) ($r['silent'] ?? 0), (int) ($r['returned'] ?? 0)];
    }
}
