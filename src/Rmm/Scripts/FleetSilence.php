<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Scripts;

use RivetCore\Rmm\Support\Sql;

/**
 * Was a silence one computer that was off, or an outage between the fleet and the server that the scheduler cannot see (web server, certificate, firewall, internet)?
 * Asked only for a start whose sole evidence is the silence.
 *
 * An outage looks like this: the computers that were there fall silent within minutes of each other, come back within minutes of each other, and show that they were
 * RUNNING meanwhile: an agent without a connection keeps sampling and brings the backlog. Computers that are switched off and on together (a power timer, the closing time
 * of a shop) bring none, so they are never taken for an outage, however many they are. A start is held back when at least a third of the computers that came back brought that
 * proof ({@see DeviceStart::UP}) and the silence and the return were common, for the whole installation AND for the computer's own client:
 *
 *  - installation: at least {@see MIN_DEVICES} computers and at least half of those the server heard when the silence began. Three, because two computers are often
 *    switched on together; half, because an outage that reaches fewer still leaves each computer's own backlog as proof ({@see DeviceStart});
 *  - client (a department, in a single company) with at least {@see MIN_DEVICES} computers there: at least half of them. Another client that goes home together
 *    therefore holds nobody else back;
 *  - a smaller client cannot be judged by itself, so the other clients decide: more than half of them must have been silent (each: at least half of its computers).
 *    An outage reaches many clients, a closing time one. When the only other client was silent too, nothing tells the two apart; the start is then held back,
 *    because a missed start is made up for by the next time or start and a script that runs on every computer after an outage cannot be taken back.
 *
 * An agent retries at most every 15 minutes, so the return is known for certain only {@see RETURN_S} after the first one: until then a start waits, but only when
 * enough computers did fall silent together and it is still open: when half of them (at least {@see MIN_DEVICES}, or all) are back and none was running, they were switched on.
 * A computer that has only delivered an old check-in so far (the one it could not send when the silence began) has said nothing yet: it is back, but undecided until its next one.
 * One question is asked once per pass for all computers with the same times, and at most {@see MAX_QUESTIONS} in a pass.
 *
 * @internal
 */
final class FleetSilence
{
    public const OK = 'ok';
    public const WAIT = 'wait';
    public const OUTAGE = 'outage';
    /** Not asked in this pass: the caller leaves the start as it is, so it comes first in the next one. */
    public const LATER = 'later';
    public const MIN_DEVICES = 3;
    public const RETURN_S = 1200;
    public const MAX_QUESTIONS = 50;

    /** @var array<string,array<int,array{there:int,silent:int,returned:int,up:int,undecided:int}>> times => client => computers */
    private array $seen = [];

    public function __construct(private readonly Sql $sql)
    {
    }

    /** @return self::OK|self::WAIT|self::OUTAGE|self::LATER */
    public function verdict(int $clientId, int $from, int $back, int $gapMin, int $now): string
    {
        // Rounded, so the computers of one outage share one question.
        $step = $back - $from >= 3600 ? 300 : 100;
        [$from, $back] = [intdiv($from, $step) * $step, intdiv($back, $step) * $step];
        $key = "$from:$back:$gapMin";
        if (!isset($this->seen[$key])) {
            if (count($this->seen) >= self::MAX_QUESTIONS) {
                return self::LATER;
            }
            $third = intdiv(max(1, $back - $from), 3);
            $this->seen[$key] = $this->count($from, min(intdiv($gapMin * 2, 3), $third), $back - min(self::RETURN_S, $third), $back + self::returnS($gapMin), $gapMin);
        }
        $seen = $this->seen[$key];
        [$silent, $returned, $up, $undecided] = array_map(static fn (string $k): int => (int) array_sum(array_column($seen, $k)), ['silent', 'returned', 'up', 'undecided']);
        if ($up * 3 >= $returned && $up > 0 && self::together($seen, $clientId, 'returned')) {
            return self::OUTAGE;
        }
        if ($up === 0 && $returned - $undecided >= min($silent, max(self::MIN_DEVICES, intdiv($silent + 1, 2)))) {
            return self::OK;   // back, and none of them was running: switched on
        }

        return $now < $back + ($undecided > 0 ? self::returnS($gapMin) : self::RETURN_S) && self::together($seen, $clientId, 'silent') ? self::WAIT : self::OK;
    }

    /**
     * @param array<int,array{there:int,silent:int,returned:int,up:int,undecided:int}> $clients
     * @param 'silent'|'returned' $what
     */
    private static function together(array $clients, int $clientId, string $what): bool
    {
        $all = array_sum(array_column($clients, $what));
        if ($all < self::MIN_DEVICES || $all * 2 < array_sum(array_column($clients, 'there'))) {
            return false;
        }
        $half = static fn (array $c): bool => $c[$what] * 2 >= $c['there'];
        $own = $clients[$clientId] ?? null;
        if ($own !== null && $own['there'] >= self::MIN_DEVICES) {
            return $half($own);
        }
        unset($clients[$clientId]);

        return count(array_filter($clients, $half)) * 2 > count($clients);
    }

    /** {@see RETURN_S}, longer when the check-ins are further apart than usual: the proof can come one check-in after the return. Below the hour a waiting start is kept at least. */
    private static function returnS(int $gapMin): int
    {
        return min(3300, max(self::RETURN_S, 900 + intdiv($gapMin, 3)));
    }

    /** @return array<int,array{there:int,silent:int,returned:int,up:int,undecided:int}> per client: computers heard when the silence began, those not heard after it began, those of them heard again around the return, those of these that were running, and those of these whose newest sample is still from before the return */
    private function count(int $from, int $around, int $backFrom, int $backUntil, int $gapMin): array
    {
        $at = static fn (int $t): string => gmdate('Y-m-d H:i:s', $t);
        $heard = 'SELECT DISTINCT device_id FROM endpoint_agent_checkins WHERE received_at';
        $out = [];
        foreach ($this->sql->all("SELECT d.client_id, COUNT(*) AS there, COALESCE(SUM(m.device_id IS NULL), 0) AS silent, COALESCE(SUM(m.device_id IS NULL AND b.device_id IS NOT NULL), 0) AS returned,
                COALESCE(SUM(m.device_id IS NULL AND b.device_id IS NOT NULL AND u.device_id IS NOT NULL), 0) AS up,
                COALESCE(SUM(m.device_id IS NULL AND b.device_id IS NOT NULL AND u.device_id IS NULL AND d.last_collected_at IS NOT NULL AND d.last_collected_at <= DATE_SUB(d.last_checkin_at, INTERVAL ? SECOND)), 0) AS undecided
            FROM ($heard BETWEEN ? AND ?) t JOIN endpoint_agent_devices d ON d.device_id = t.device_id LEFT JOIN ($heard > ? AND received_at < ?) m ON m.device_id = t.device_id
            LEFT JOIN ($heard BETWEEN ? AND ?) b ON b.device_id = t.device_id
            LEFT JOIN rmm_device_starts u ON u.device_id = t.device_id AND u.kind = 'up' AND u.detected_at BETWEEN ? AND ? GROUP BY d.client_id",
            [$gapMin, $at($from - $around), $at($from + $around), $at($from + $around), $at(min($from + $around + $gapMin, $backFrom)), $at($backFrom), $at($backUntil), $at($backFrom), $at($backUntil)]) as $r) {
            $out[(int) $r['client_id']] = ['there' => (int) $r['there'], 'silent' => (int) $r['silent'], 'returned' => (int) $r['returned'], 'up' => (int) $r['up'], 'undecided' => (int) $r['undecided']];
        }

        return $out;
    }
}
