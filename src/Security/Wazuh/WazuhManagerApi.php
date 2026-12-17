<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/**
 * The part of the Wazuh Manager API (5.x) that Rivet uses. See docs/modules/wazuh.md for the verified endpoints.
 *
 * @api
 */
interface WazuhManagerApi
{
    /** The manager's release (`GET /` api_version, a leading `v` removed), for example `5.0.0`. @throws WazuhException */
    public function version(): string;

    /** @return list<WazuhAgent> every agent except the manager (`000`). @throws WazuhException */
    public function agents(): array;

    /** @return array<string,int> connection status => count (`GET /agents/summary/status`). @throws WazuhException */
    public function agentStatusSummary(): array;

    /** @return list<WazuhGroup> @throws WazuhException */
    public function groups(): array;

    /** `POST /groups`. @throws WazuhException */
    public function createGroup(string $name): void;

    /** `PUT /agents/{agent_id}/group/{group_id}`. @throws WazuhException */
    public function assignAgentToGroup(string $agentId, string $group): void;
}
