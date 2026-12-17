<?php

declare(strict_types=1);

namespace RivetCore\Security;

/**
 * Marks a {@see SecurityProvider} whose `health($clientId)` (no device) asks one remote service, so a company-wide connection gives the same answer for every
 * client it serves. {@see SecurityHealthMonitor} then asks it once and stores that answer for each served client, instead of calling the service once per client.
 * A provider that summarises Rivet's own data per client (ClamAV) does not implement this and is asked per client.
 *
 * @api
 */
interface SharedHealthProvider extends SecurityProvider
{
}
