<?php

declare(strict_types=1);

namespace RivetCore\Security;

/**
 * Tells Core which approval role a user holds for a client (`super_admin`, `manager`, `technician`, or an edition's own token, see
 * {@see Config\ApprovalPolicy}). Core does not know who holds a role: the edition answers, the configuration approval rule (a super admin needs no second
 * approval, a technician's change needs a super admin or manager, the author never approves their own) is applied to that answer. An edition that passes no
 * resolver gets `technician` for everyone, which fails closed (every change waits for approval and nobody the policy exempts exists).
 *
 * @api
 */
interface SecurityRoleResolver
{
    /** @return string a lower-case role token (`/^[a-z][a-z0-9_]{0,31}$/`) */
    public function roleOf(int $userId, int $clientId): string;
}
