<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/**
 * Implemented by a {@see WazuhConnectionResolver} that can answer from a company-wide Wazuh connection. One manager then serves several clients, so the
 * callers must not treat each client as a manager of its own: health and the agent list are read once, and an agent is linked to a device only when exactly
 * one client could own it ({@see WazuhManagement::syncAgents()}).
 *
 * @api
 */
interface WazuhGlobalScope
{
    /** True when the client's connection is the company-wide one (the client has no connection row of its own). */
    public function usesGlobal(int $clientId): bool;

    /**
     * The clients served by the enabled company-wide connection (empty when there is none, it is disabled or incomplete).
     *
     * @return list<int>
     */
    public function servedClients(): array;
}
