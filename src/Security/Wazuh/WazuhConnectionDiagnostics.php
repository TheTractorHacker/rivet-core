<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/**
 * Optional companion of a {@see WazuhConnectionResolver}: says why `resolve()` returned null, so the messages tell "no connection was set up" from "it is switched
 * off" or "it is incomplete". A resolver without it gets the generic "not configured" answer. A manager that is configured but does not answer is not a resolver
 * matter: health reports it as `down` with the reason from the connection attempt.
 *
 * @api
 */
interface WazuhConnectionDiagnostics
{
    public const NONE = 'none';
    public const DISABLED = 'disabled';
    public const INCOMPLETE = 'incomplete';

    /** @return array{0:string,1:string} one of the constants above, and the safe message to show */
    public function whyMissing(int $clientId): array;
}
