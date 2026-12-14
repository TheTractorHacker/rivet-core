<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Remote\Provider;

/**
 * The remote access providers this install knows, by id. Registering the same id twice or an id that is not a plain token is a programming error (it throws).
 *
 * @api
 */
final class RemoteProviderRegistry
{
    public const TOKEN_RE = '/^[a-z][a-z0-9_]{0,31}$/D';

    /** Ids a provider may not take: the redeem answer files the provider block under its id next to these keys. */
    public const RESERVED = ['ok', 'session_id', 'node', 'kind', 'technician', 'provider', 'notice', 'expires_in', 'report', 'bg_authorization', 'error', 'message'];

    /** @var array<string,RemoteAccessProvider> */
    private array $providers = [];

    public function register(RemoteAccessProvider $provider): void
    {
        $id = $provider->id();
        if (preg_match(self::TOKEN_RE, $id) !== 1 || in_array($id, self::RESERVED, true)) {
            throw new \InvalidArgumentException('A remote access provider id must be a lower-case token that is not reserved.');
        }
        if (isset($this->providers[$id])) {
            throw new \LogicException("The remote access provider '$id' is already registered.");
        }
        $this->providers[$id] = $provider;
    }

    public function has(string $id): bool
    {
        return isset($this->providers[$id]);
    }

    public function get(string $id): ?RemoteAccessProvider
    {
        return $this->providers[$id] ?? null;
    }

    /** @return list<string> */
    public function ids(): array
    {
        return array_keys($this->providers);
    }
}
