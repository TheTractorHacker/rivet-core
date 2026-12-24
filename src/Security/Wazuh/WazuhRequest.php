<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/**
 * One HTTP request to a Wazuh endpoint. `headers` may hold an Authorization value, so it is hidden from var_dump.
 *
 * @api
 */
final class WazuhRequest
{
    /**
     * @param array<string,string> $headers
     * @param list<string> $allowedNetworks
     */
    public function __construct(
        public readonly string $method,
        public readonly string $url,
        private readonly array $headers = [],
        public readonly ?string $body = null,
        public readonly ?string $caPem = null,
        public readonly array $allowedNetworks = [],
        /** The most this one request may take, in milliseconds (connect and answer together); null = the transport's own limit. */
        public readonly ?int $timeoutMs = null,
    ) {
    }

    /** @return array<string,string> */
    public function headers(): array
    {
        return $this->headers;
    }

    /** @return array<string,mixed> */
    public function __debugInfo(): array
    {
        return ['method' => $this->method, 'url' => $this->url, 'headers' => array_keys($this->headers)];
    }
}
