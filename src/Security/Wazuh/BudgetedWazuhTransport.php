<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/**
 * The transport a page request uses: every call counts against one time budget (connect, sign-in and answers together, `$budgetSeconds`, started when this
 * object is first used; a pause of more than two seconds between calls starts a new budget), each request gets only what is left of it, and a manager that did not answer in time is remembered for
 * `$rememberSeconds` ({@see WazuhSlowMemory}) so the following pages do not wait for it again. The result is a normal {@see WazuhException} with code
 * {@see WazuhException::TIMEOUT}; callers show their stored data. The scheduled sync does not use this class: it keeps the transport's own, longer limit.
 *
 * @api
 */
final class BudgetedWazuhTransport implements WazuhTransport
{
    /** Calls closer together than this belong to one page request; a longer pause starts a new budget (a long-lived object serves many requests). */
    private const WINDOW_GAP_SECONDS = 2.0;

    private int $startedAt = 0;
    private int $lastEnd = 0;

    public function __construct(
        private readonly WazuhTransport $inner,
        private readonly float $budgetSeconds = 5.0,
        private readonly ?WazuhSlowMemory $memory = null,
        private readonly int $rememberSeconds = 60,
    ) {
    }

    public function send(WazuhRequest $request): WazuhResponse
    {
        $origin = self::originOf($request->url);
        if ($this->rememberSeconds > 0 && $this->memory?->isSlow($origin) === true) {
            throw new WazuhException('The Wazuh server did not answer in time a moment ago. It is not asked again for a short while.', WazuhException::TIMEOUT);
        }
        $now = hrtime(true);
        if ($this->startedAt === 0 || ($now - $this->lastEnd) / 1e9 > self::WINDOW_GAP_SECONDS) {
            $this->startedAt = $now;
        }
        $left = (int) floor($this->budgetSeconds * 1000 - ($now - $this->startedAt) / 1_000_000);
        if ($left < 100) {
            throw new WazuhException('The Wazuh server did not answer in time.', WazuhException::TIMEOUT);
        }
        $limited = new WazuhRequest($request->method, $request->url, $request->headers(), $request->body, $request->caPem, $request->allowedNetworks, $request->timeoutMs === null ? $left : min($left, $request->timeoutMs));
        try {
            return $this->inner->send($limited);
        } catch (WazuhException $e) {
            if ($e->getCode() === WazuhException::TIMEOUT && $this->rememberSeconds > 0) {
                $this->memory?->mark($origin, $this->rememberSeconds);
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
