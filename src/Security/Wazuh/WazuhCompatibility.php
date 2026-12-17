<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Security\HealthStatus;
use RivetCore\Security\UpgradeInfo;

/**
 * The Wazuh compatibility matrix (`compatibility.json`: min, tested, latest_seen, eol) and the check health() uses. A new upstream version is
 * "supported" only after it is raised in `tested` by a change that shows the conformance suite passing against it.
 *
 * @api
 */
final class WazuhCompatibility
{
    public function __construct(private readonly UpgradeInfo $info)
    {
    }

    public static function bundled(): self
    {
        $raw = file_get_contents(__DIR__ . '/compatibility.json');
        $d = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($d) || !is_string($d['min'] ?? null) || !is_string($d['tested'] ?? null)) {
            throw new \LogicException('compatibility.json is missing or broken.');
        }
        $eol = array_values(array_filter(is_array($d['eol'] ?? null) ? $d['eol'] : [], 'is_string'));

        return new self(new UpgradeInfo($d['min'], $d['tested'], is_string($d['latest_seen'] ?? null) ? $d['latest_seen'] : null, $eol));
    }

    public function info(): UpgradeInfo
    {
        return $this->info;
    }

    /** @return array{0:HealthStatus,1:string} the health a manager version earns, with a message for people */
    public function assess(string $version): array
    {
        return match ($this->info->classify($version)) {
            'supported' => [HealthStatus::Ok, "Wazuh $version is supported."],
            'untested_new' => [HealthStatus::Degraded, "Wazuh $version is newer than the newest tested release ({$this->info->tested}); it works at your own risk until Rivet is tested against it."],
            'unsupported_old' => [HealthStatus::Down, "Wazuh $version is older than the oldest supported release ({$this->info->min}); upgrade the manager."],
            default => [HealthStatus::Down, "Wazuh $version is end of life; upgrade the manager."],
        };
    }
}
