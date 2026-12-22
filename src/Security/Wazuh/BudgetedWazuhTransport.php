<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/**
 * The transport a page request uses. Every manager or Indexer address gets its **own** time budget (`$budgetSeconds`, connect, sign-in and answers together),
 * and the whole request has an overall cap (`$totalSeconds`), so one slow connection cannot use up the time of the others. Each call gets what is left of its
 * own budget and of the cap, whichever is smaller. Results, all a {@see WazuhException}:
 *  - {@see WazuhException::TIMEOUT}: the address did not answer in the time it had;
 *  - {@see WazuhException::SKIPPED}: the request's overall time was already used up, the address was **not asked** (nothing is known about it).
 * An address is remembered as slow ({@see WazuhSlowMemory}, `$rememberSeconds`) only when its very first call of the request got its full share and still
 * did not answer: a manager that answers but needs long for a big list is not marked, and an address that did not get a turn is never marked. A pause of more
 * than two seconds between calls starts new budgets (a long-lived object serves many requests). The scheduled sync does not use this class.
 *
 * @api
 */
final class BudgetedWazuhTransport implements WazuhTransport
{
    private const WINDOW_GAP_SECONDS = 2.0;

    /** @var array<string,array{start:int,answered:int}> */
    private array $origins = [];
    private int $windowStart = 0;
    private int $lastEnd = 0;

    public function __construct(
        private readonly WazuhTransport $inner,
        private readonly float $budgetSeconds = 5.0,
        private readonly ?WazuhSlowMemory $memory = null,
        private readonly int $rememberSeconds = 60,
        private readonly float $totalSeconds = 20.0,
    ) {
    }

    public function send(WazuhRequest $request): WazuhResponse
    {
        $origin = self::originOf($request->url);
        if ($this->rememberSeconds > 0 && $this->memory?->isSlow($origin) === true) {
            throw new WazuhException('The Wazuh server did not answer in time a moment ago. It is not asked again for a short while.', WazuhException::TIMEOUT);
        }
        $now = hrtime(true);
        if ($this->windowStart === 0 || ($now - $this->lastEnd) / 1e9 > self::WINDOW_GAP_SECONDS) {
            $this->windowStart = $now;
            $this->origins = [];
        }
        $this->origins[$origin] ??= ['start' => $now, 'answered' => 0];
        $leftTotal = (int) floor($this->totalSeconds * 1000 - ($now - $this->windowStart) / 1_000_000);
        $leftOwn = (int) floor($this->budgetSeconds * 1000 - ($now - $this->origins[$origin]['start']) / 1_000_000);
        if ($leftTotal < 100) {
            throw new WazuhException('The Wazuh server was not asked: the time of this request was used up.', WazuhException::SKIPPED);
        }
        if ($leftOwn < 100) {
            throw new WazuhException('The Wazuh server did not answer in time.', WazuhException::TIMEOUT);
        }
        $limit = min($leftOwn, $leftTotal);
        $limited = new WazuhRequest($request->method, $request->url, $request->headers(), $request->body, $request->caPem, $request->allowedNetworks, $request->timeoutMs === null ? $limit : min($limit, $request->timeoutMs));
        try {
            $r = $this->inner->send($limited);
            ++$this->origins[$origin]['answered'];

            return $r;
        } catch (WazuhException $e) {
            if ($e->getCode() === WazuhException::TIMEOUT && $leftOwn > $leftTotal) {
                $e->fullShare = false;   // the overall cap, not its own budget, ended the wait
            }
            if ($e->getCode() === WazuhException::TIMEOUT && $this->rememberSeconds > 0 && $this->origins[$origin]['answered'] === 0 && $leftOwn <= $leftTotal && $limit >= (int) ($this->budgetSeconds * 1000) - 50) {
                $this->memory?->mark($origin, $this->rememberSeconds, 'timeout');   // it had its full share, and gave no answer at all
            }
            throw $e;
        } finally {
            $this->lastEnd = hrtime(true);
        }
    }

    /** Scheme, host and port of an address: what "the same manager" means here. */
    public static function originOf(string $url): string
    {
        $p = parse_url(strtolower($url));

        return ($p['scheme'] ?? 'https') . '://' . rtrim((string) ($p['host'] ?? ''), '.') . (isset($p['port']) ? ':' . $p['port'] : '');
    }
}
