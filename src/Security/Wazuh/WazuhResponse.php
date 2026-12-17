<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/** @api */
final class WazuhResponse
{
    public function __construct(public readonly int $status, public readonly string $body)
    {
    }

    /** @return array<string,mixed>|null */
    public function json(): ?array
    {
        $d = json_decode($this->body, true);

        return is_array($d) ? $d : null;
    }
}
