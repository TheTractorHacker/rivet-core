<?php

declare(strict_types=1);

namespace RivetCore\Security;

use RivetCore\Rmm\Settings\RmmSettings;

/**
 * The security providers this install knows, by id. Registering the same id twice or an id that is not a plain token is a programming error (it throws).
 * Registering a provider changes nothing by itself: {@see enabled()} lists the ones the module switches allow.
 *
 * @api
 */
final class ProviderRegistry
{
    public const TOKEN_RE = '/^[a-z][a-z0-9_]{0,31}$/D';

    /** @var array<string,SecurityProvider> */
    private array $providers = [];

    public function register(SecurityProvider $provider): void
    {
        $id = $provider->id();
        if (preg_match(self::TOKEN_RE, $id) !== 1) {
            throw new \InvalidArgumentException('A security provider id must be a lower-case token.');
        }
        if (isset($this->providers[$id])) {
            throw new \LogicException("The security provider '$id' is already registered.");
        }
        $this->providers[$id] = $provider;
    }

    public function has(string $id): bool
    {
        return isset($this->providers[$id]);
    }

    public function get(string $id): ?SecurityProvider
    {
        return $this->providers[$id] ?? null;
    }

    /** @return array<string,SecurityProvider> every registered provider, by id (switches ignored) */
    public function all(): array
    {
        return $this->providers;
    }

    /**
     * The providers the switches allow: none unless `security_config` and `security_providers` are on; a provider that has a switch of its own
     * (`wazuh`, `clamav`) also needs that one on. Pass {@see RmmSettings::features()}.
     *
     * @param array<string,bool> $features
     * @return array<string,SecurityProvider>
     */
    public function enabled(array $features): array
    {
        $features = RmmSettings::withSecurityDependencies($features);
        if (empty($features['security_config']) || empty($features['security_providers'])) {
            return [];
        }
        $out = [];
        foreach ($this->providers as $id => $p) {
            if (isset(RmmSettings::SECURITY_REQUIRES[$id]) && empty($features[$id])) {
                continue;
            }
            $out[$id] = $p;
        }

        return $out;
    }
}
