<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/**
 * One client's connection to a Wazuh deployment: the Manager API (JWT, port 55000 by default), optionally the Indexer (for findings counts) and the
 * dashboard (for deep links). TLS verification is always on; `caPem` pins a private CA, there is no switch that turns verification off.
 * Secrets (`apiPassword`, `indexerPassword`) are hidden from var_dump and from serialisation.
 *
 * @api
 */
final class WazuhConnection
{
    /** @param list<string> $allowedNetworks CIDRs of internal networks the manager may live in (see {@see \RivetCore\Webhooks\UrlPolicy}) */
    public function __construct(
        public readonly string $managerUrl,
        public readonly string $apiUser,
        private readonly string $apiPassword,
        public readonly ?string $indexerUrl = null,
        public readonly ?string $indexerUser = null,
        private readonly ?string $indexerPassword = null,
        public readonly ?string $dashboardUrl = null,
        public readonly ?string $dashboardLinkTemplate = null,
        public readonly ?string $caPem = null,
        public readonly array $allowedNetworks = [],
        /** Which connection this is ({@see WazuhConnectionIdentity}): what an agent link records. Empty for a connection built without a stored row. */
        public readonly string $identity = '',
    ) {
    }

    public function apiPassword(): string
    {
        return $this->apiPassword;
    }

    public function indexerPassword(): ?string
    {
        return $this->indexerPassword;
    }

    public function hasIndexer(): bool
    {
        return $this->indexerUrl !== null && $this->indexerUrl !== '' && $this->indexerUser !== null && $this->indexerPassword !== null;
    }

    /**
     * Builds a connection from the stored non-secret settings and the unsealed secrets; null when the mandatory parts are missing.
     *
     * @param array<string,mixed> $settings
     * @param array<string,string> $secrets
     * @param int|null $rowId the id of the `security_integration` row, for the connection's identity
     */
    public static function fromParts(array $settings, array $secrets, ?int $rowId = null): ?self
    {
        $str = static fn (string $k): ?string => isset($settings[$k]) && is_string($settings[$k]) && $settings[$k] !== '' ? $settings[$k] : null;
        $manager = $str('manager_url');
        $user = $str('api_user');
        $pass = $secrets['api_password'] ?? '';
        if ($manager === null || $user === null || $pass === '') {
            return null;
        }
        $nets = [];
        if (isset($settings['allowed_networks']) && is_array($settings['allowed_networks'])) {
            foreach ($settings['allowed_networks'] as $n) {
                if (is_string($n) && $n !== '') {
                    $nets[] = $n;
                }
            }
        }
        $ipass = ($secrets['indexer_password'] ?? '') !== '' ? $secrets['indexer_password'] : null;

        return new self($manager, $user, $pass, $str('indexer_url'), $str('indexer_user'), $ipass, $str('dashboard_url'), $str('dashboard_link_template'), $str('ca_pem'), $nets, $rowId === null ? '' : WazuhConnectionIdentity::of($rowId, $manager));
    }

    /** @return array<string,mixed> */
    public function __debugInfo(): array
    {
        return ['managerUrl' => $this->managerUrl, 'apiUser' => $this->apiUser, 'indexerUrl' => $this->indexerUrl, 'dashboardUrl' => $this->dashboardUrl, 'secrets' => '[hidden]'];
    }

    /** @return array<string,mixed> */
    public function __serialize(): array
    {
        throw new \LogicException('A WazuhConnection holds secrets and is not serialisable.');
    }
}
