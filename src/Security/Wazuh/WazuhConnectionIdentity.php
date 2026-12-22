<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/**
 * The identity of one Wazuh connection: the id of its `security_integration` row and a hash of its manager address. An agent link records it, because an agent id
 * is only meaningful on the manager that issued it. A deleted and re-created row gets a new id, an edited address a new hash, so a link made under another
 * connection never matches. A link with an empty identity (made before the identity existed) matches no connection.
 *
 * @api
 */
final class WazuhConnectionIdentity
{
    public static function of(int $rowId, string $managerUrl): string
    {
        return $rowId . ':' . substr(hash('sha256', self::normalise($managerUrl)), 0, 16);
    }

    /** Case, a trailing dot on the host and a trailing slash do not make a different manager. */
    public static function normalise(string $url): string
    {
        $u = strtolower(trim($url));
        $p = parse_url($u);
        if (!is_array($p) || !isset($p['host'])) {
            return rtrim($u, '/');
        }

        return ($p['scheme'] ?? 'https') . '://' . rtrim($p['host'], '.') . (isset($p['port']) ? ':' . $p['port'] : '') . rtrim($p['path'] ?? '', '/');
    }
}
