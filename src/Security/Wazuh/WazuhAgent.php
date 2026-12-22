<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/**
 * A Wazuh agent as the Manager API lists it (`GET /agents`). Agent `000` is the manager itself.
 *
 * @api
 */
final class WazuhAgent
{
    /** @param list<string> $groups */
    public function __construct(
        public readonly string $id,
        public readonly string $name,
        public readonly ?string $ip,
        public readonly ?string $registerIp,
        public readonly string $status,
        public readonly ?string $version,
        public readonly array $groups,
        public readonly ?string $osName,
        public readonly ?string $osPlatform,
        public readonly ?\DateTimeImmutable $lastKeepAlive,
        public readonly ?string $registeredAt = null,
    ) {
    }

    /** @param array<string,mixed> $a one `affected_items` entry */
    public static function fromApi(array $a): ?self
    {
        $id = $a['id'] ?? null;
        if (!is_string($id) || preg_match('/^\d{3,}$/D', $id) !== 1) {
            return null;
        }
        $s = static fn (mixed $v): ?string => is_string($v) && $v !== '' ? $v : null;
        $os = isset($a['os']) && is_array($a['os']) ? $a['os'] : [];
        $groups = [];
        foreach (is_array($a['group'] ?? null) ? $a['group'] : [] as $g) {
            if (is_string($g) && $g !== '') {
                $groups[] = $g;
            }
        }
        $ka = null;
        if (is_string($a['lastKeepAlive'] ?? null)) {
            try {
                $ka = new \DateTimeImmutable($a['lastKeepAlive']);
            } catch (\Exception) {
                $ka = null;
            }
        }
        $version = $s($a['version'] ?? null);
        if ($version !== null) {
            $version = preg_replace('/^Wazuh\s+v?/i', '', $version) ?? $version;
        }

        return new self($id, is_string($a['name'] ?? null) ? $a['name'] : '', $s($a['ip'] ?? null), $s($a['registerIP'] ?? null), is_string($a['status'] ?? null) ? $a['status'] : 'unknown', $version, $groups, $s($os['name'] ?? null), $s($os['platform'] ?? null), $ka, $s($a['dateAdd'] ?? null));
    }

    public function isManager(): bool
    {
        return $this->id === '000';
    }
}
