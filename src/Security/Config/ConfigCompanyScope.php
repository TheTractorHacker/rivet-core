<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

/**
 * The host's switch and device map for company-wide configuration profiles (one configuration for the whole company, owned by `client_id` 0, with the
 * least specific layer `company`). It follows the pattern of {@see \RivetCore\Security\Wazuh\WazuhGlobalScope}: an edition that has departments under one company
 * passes an implementation as the host option `config_company_scope`; an edition that does not (a multi-tenant MSP edition must not) passes none, and
 * company-wide profiles then can not be created, read, approved or deployed at all: everything behaves as before.
 *
 * Who may act on a company-wide profile: BOTH the access policy says yes to the ability on the subject `('company', 0)` (an edition's policy may answer by role
 * only and ignore the subject, as the existing endpoint policies do, so this alone never grants it) AND {@see holdsAllDepartments()} says the person sees every
 * department (see {@see ConfigAccess}). Core never asks the policy about `('client', 0)`: the owner id 0 is not a department.
 *
 * @api
 */
interface ConfigCompanyScope
{
    /** The switch. False (the default of every edition) keeps Core exactly as it was. */
    public function enabled(): bool;

    /**
     * True only for a person whose department access is unlimited: the same answer as `RmmTenancyInterface::visibleClientIds($userId) === null`. A person limited
     * to a list is false, an empty list is false, and a list that holds only `0` or `-1` means NO department, so it is false too (never "no limit", never the
     * company-wide owner). Core wraps the host's answer with its own look at the tenancy ({@see ConfigCompanyGuard}); both must say yes.
     */
    public function holdsAllDepartments(int $userId): bool;

    /**
     * The department (client id) of each device, for the devices that exist. Unknown devices are left out; a device that moved is answered with its CURRENT department.
     *
     * @param list<int> $deviceIds
     * @return array<int,int> device id => department client id (always greater than 0)
     */
    public function departmentsOf(array $deviceIds): array;

    /**
     * Every device that configuration can be deployed to, with its department, at most `$limit` of them (used to list the devices a company profile does not cover yet).
     *
     * @return array<int,int> device id => department client id
     */
    public function devices(int $limit): array;
}
