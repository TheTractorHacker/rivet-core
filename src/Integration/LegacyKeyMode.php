<?php

declare(strict_types=1);

namespace RivetCore\Integration;

/**
 * Per-instance policy for the legacy shared X-Api-Key header (setting `legacy_api_key_mode`).
 *   Accept         - legacy keys authenticate; each call is logged (key id, user agent, IP) to inventory consumers.
 *   AcceptAndWarn  - as Accept, and the response carries a deprecation warning header.
 *   Refuse         - legacy keys are answered 401 pointing at the token endpoint (RivetIT today).
 * An unknown or missing stored value resolves to the edition default, never silently to a more permissive mode than that default.
 *
 * @api
 */
enum LegacyKeyMode: string
{
    case Accept = 'accept';
    case AcceptAndWarn = 'accept_and_warn';
    case Refuse = 'refuse';

    public static function fromSetting(?string $value, self $default): self
    {
        return self::tryFrom(strtolower(trim((string) $value))) ?? $default;
    }

    public function accepts(): bool
    {
        return $this !== self::Refuse;
    }

    public function warns(): bool
    {
        return $this === self::AcceptAndWarn;
    }

    /**
     * What to do with a request that presented a legacy key.
     *
     * @return array{authenticate:bool, log:bool, warn:bool}
     */
    public function decide(): array
    {
        return ['authenticate' => $this->accepts(), 'log' => $this->accepts(), 'warn' => $this->warns()];
    }

    /**
     * The audit-log description for an accepted legacy call. Carries key id, user agent and IP only; the key string is never an input,
     * so it cannot be logged. Control characters are stripped and the user agent is truncated.
     */
    public static function consumerLine(int $keyId, string $userAgent, string $ip): string
    {
        $ua = mb_substr((string) preg_replace('/[^\x20-\x7E]/', '?', $userAgent), 0, 200);
        $ipClean = mb_substr((string) preg_replace('/[^0-9A-Fa-f:.]/', '', $ip), 0, 45);
        return 'Legacy API key #' . $keyId . ' used from ' . $ipClean . ' (' . $ua . ')';
    }
}
