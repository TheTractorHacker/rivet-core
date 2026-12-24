<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

/**
 * Wraps the host's {@see ConfigCompanyScope} so that "all departments" is also judged by Core's own tenancy ({@see \RivetCore\Rmm\Contracts\RmmTenancyInterface::visibleClientIds()}):
 * only `null` (unrestricted) counts. A list, an empty list, `[0]` and `[-1]` do not, whatever the host's own answer is. Everything else is the host's.
 *
 * @internal
 */
final class ConfigCompanyGuard implements ConfigCompanyScope
{
    /** @param \Closure(int):?list<int> $visibleClientIds */
    public function __construct(private readonly ConfigCompanyScope $inner, private readonly \Closure $visibleClientIds)
    {
    }

    public function enabled(): bool
    {
        return $this->inner->enabled();
    }

    public function holdsAllDepartments(int $userId): bool
    {
        return $userId > 0 && ($this->visibleClientIds)($userId) === null && $this->inner->holdsAllDepartments($userId);
    }

    public function departmentsOf(array $deviceIds): array
    {
        return $this->inner->departmentsOf($deviceIds);
    }

    public function devices(int $limit): array
    {
        return $this->inner->devices($limit);
    }
}
