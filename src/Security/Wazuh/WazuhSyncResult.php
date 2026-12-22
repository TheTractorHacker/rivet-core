<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/**
 * Outcome of one agent inventory sync. `linked` were mapped this run; `alreadyLinked` were mapped before (a repeat run changes nothing);
 * `ambiguous` need a person (agent id => candidate device ids) and are never linked automatically; `unmatched` are agents with no device
 * (agent id => agent name) and are listed, never created as devices. `agentsTotal` is how many agents the manager reported (null when the producer did not say).
 * `waiting` (additive) is how many linked agents were not read because the manager lists another computer under their id: a run of the whole connection decides.
 *
 * @api
 */
final class WazuhSyncResult
{
    /**
     * @param array<string,int> $linked
     * @param list<string> $alreadyLinked
     * @param array<string,list<int>> $ambiguous
     * @param array<string,string> $unmatched
     */
    public function __construct(
        public readonly array $linked = [],
        public readonly array $alreadyLinked = [],
        public readonly array $ambiguous = [],
        public readonly array $unmatched = [],
        public readonly ?int $agentsTotal = null,
        public readonly int $waiting = 0,
    ) {
    }
}
