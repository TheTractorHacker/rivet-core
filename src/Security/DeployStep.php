<?php

declare(strict_types=1);

namespace RivetCore\Security;

/**
 * One step of a provider's deployment plan for a device (the plan is later turned into signed jobs by the configuration module). `action` is a
 * short token such as `backup`, `write`, `validate`, `reload` or `verify`.
 *
 * @api
 */
final class DeployStep
{
    /** @param array<string,scalar|null> $params */
    public function __construct(
        public readonly string $action,
        public readonly string $description,
        public readonly array $params = [],
    ) {
    }
}
