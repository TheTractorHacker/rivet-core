<?php

declare(strict_types=1);

namespace RivetCore\Security;

use RivetCore\Rmm\Support\Sql;

/**
 * The last health answer for each client's connection to a provider (table `security_provider_health`), so the dashboard and the alerting pass read a stored
 * answer and never call a provider. Written by {@see SecurityHealthMonitor}. Every statement filters on `client_id`.
 *
 * @api
 */
final class SecurityProviderHealthStore
{
    /** The failed checks of this long are counted for the flapping rule of {@see SecurityAlerter}. */
    public const FLAP_WINDOW_SECONDS = 21600;

    public function __construct(private readonly Sql $sql)
    {
    }

    /**
     * Stores the answer. `$clientId` 0 is the company-wide connection itself (the full answer; the clients it serves each get a general one). The stored
     * `failure_streak` counts the checks in a row that were `down` or `degraded` and starts again at 0 with the first other answer.
     */
    public function record(int $clientId, string $provider, ProviderHealth $health): void
    {
        if ($clientId < 0 || preg_match(ProviderRegistry::TOKEN_RE, $provider) !== 1) {
            throw new \InvalidArgumentException('A health record needs a client and a provider token.');
        }
        $bad = in_array($health->status, [HealthStatus::Down, HealthStatus::Degraded], true);
        $at = ($health->checkedAt ?? new \DateTimeImmutable('@' . $this->sql->time()))->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s');
        $cut = gmdate('Y-m-d H:i:s', $this->sql->time() - self::FLAP_WINDOW_SECONDS);
        // the failures of the last FLAP_WINDOW_SECONDS are counted apart from the streak, so a connection that goes down, down, ok, over and over still shows (the
        // window columns are assigned before `failure_streak`'s reset matters: assignments run left to right and each reads the old window)
        $this->sql->run(
            'INSERT INTO security_provider_health (client_id, provider, status, message, checked_at, failure_streak, window_started_at, window_failures) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE '
            . "window_failures = IF(window_started_at IS NULL OR window_started_at < ?, IF(VALUES(status) IN ('down','degraded'), 1, 0), IF(VALUES(status) IN ('down','degraded'), window_failures + 1, window_failures)), "
            . "window_started_at = IF(window_started_at IS NULL OR window_started_at < ?, IF(VALUES(status) IN ('down','degraded'), VALUES(window_started_at), NULL), window_started_at), "
            . "failure_streak = IF(VALUES(status) IN ('down','degraded'), failure_streak + 1, 0), status = VALUES(status), message = VALUES(message), checked_at = VALUES(checked_at)",
            [$clientId, $provider, $health->status->value, mb_substr($health->message, 0, 300), $at, $bad ? 1 : 0, $bad ? gmdate('Y-m-d H:i:s', $this->sql->time()) : null, $bad ? 1 : 0, $cut, $cut]
        );
    }

    public function forget(int $clientId, string $provider): void
    {
        $this->sql->run('DELETE FROM security_provider_health WHERE client_id = ? AND provider = ?', [$clientId, $provider]);
    }
}
