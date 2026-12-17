<?php

declare(strict_types=1);

namespace RivetCore\Security;

/**
 * The thresholds of the Security overview and of the alerting pass. Defaults are conservative; an edition may expose them as settings.
 *
 * @api
 */
final class SecurityOverviewOptions
{
    /**
     * @param int $staleSignaturesSeconds a device whose signatures are older than this is stale (default 3 days)
     * @param int $staleRulesSeconds a device whose rules are older than this is stale (default 7 days)
     * @param int $healthStaleSeconds a provider health snapshot older than this is flagged `stale` (default 6 hours)
     * @param int $topDevices how many devices the top-devices list holds
     * @param int $recentThreats how many threats the recent-threats list holds
     * @param int $listLimit the most rows of any other list (stale devices)
     * @param list<string> $threatKinds finding kinds that count as a threat (a detection), as opposed to a posture finding
     * @param string $deploymentTable the configuration lane's deployment table; used only when it exists
     */
    public function __construct(
        public readonly int $staleSignaturesSeconds = 259200,
        public readonly int $staleRulesSeconds = 604800,
        public readonly int $healthStaleSeconds = 21600,
        public readonly int $topDevices = 10,
        public readonly int $recentThreats = 10,
        public readonly int $listLimit = 50,
        public readonly array $threatKinds = ['threat', 'malware', 'virus', 'detection', 'intrusion'],
        public readonly string $deploymentTable = 'security_config_deployment',
    ) {
    }
}
