<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

use RivetCore\Contracts\AccessDenied;
use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Security\SecurityAccess;
use RivetCore\Security\SecuritySystemActor;

/**
 * The access check of the configuration module. A department (`client_id` above 0) is checked as before, on the subject `('client', id)`. Client id 0 is the
 * owner of company-wide profiles and is NEVER put to the policy as a client: an edition's access list holding only `0` or `-1` means no department, and a
 * policy that read the owner id 0 as "no limit" would hand every department-limited person the whole company. A company-wide action needs all of: the host
 * switch ({@see ConfigCompanyScope::enabled()}), a policy that exists and says yes on the subject `('company', 0)` (it may answer by role only and ignore the
 * subject, as an edition's endpoint policy does), and {@see ConfigCompanyScope::holdsAllDepartments()}. A negative client id and the system actor are refused.
 *
 * @internal
 */
final class ConfigAccess
{
    private readonly SecurityAccess $inner;

    public function __construct(private readonly ?AccessPolicyInterface $policy = null, private readonly ?ConfigCompanyScope $company = null)
    {
        $this->inner = new SecurityAccess($policy);
    }

    public function require(int|SecuritySystemActor|null $actor, string $ability, int $clientId): void
    {
        if ($clientId < 0) {
            throw new AccessDenied($ability, 'client', $clientId);
        }
        if ($clientId > 0) {
            $this->inner->require($actor, $ability, $clientId);

            return;
        }
        $this->requireCompany($actor, $ability);
    }

    /**
     * @param bool $evenWhenOff true only for ending what is already running (cancelling a rollout, rolling a device back): the person still needs the policy's
     *                          yes and access to all departments, but the host switch being off does not lock them out of undoing it; nothing new starts with it
     */
    public function requireCompany(int|SecuritySystemActor|null $actor, string $ability, bool $evenWhenOff = false): void
    {
        if ($this->company === null || (!$evenWhenOff && !$this->company->enabled()) || $this->policy === null || $actor instanceof SecuritySystemActor) {
            throw new AccessDenied($ability, 'company', 0);
        }
        if ($actor === null || !$this->company->holdsAllDepartments($actor)) {
            throw new AccessDenied($ability, 'company', 0);   // a person limited to some departments (or to none) never acts on the company as a whole
        }
        AccessDenied::unless($this->policy, $actor, $ability, 'company', 0);
    }

    public function companyEnabled(): bool
    {
        return $this->company !== null && $this->company->enabled();
    }
}
