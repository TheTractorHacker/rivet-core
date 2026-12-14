<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Remote\Provider;

use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmAuthorizer;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Technician\ActionResult;

/**
 * Changing the remote access provider of one client: administrators only (403 audited), a registered provider only (422), a provider other than `mesh` only while the
 * `remote_providers` switch is on (409). The audit row with the old and the new value comes first and is not caught: no row, no change. `null` removes the choice
 * (back to the default, `mesh`).
 *
 * @api
 */
final class RemoteProviderSettingsService
{
    public function __construct(
        private readonly RmmAuthorizer $authz,
        private readonly DbRemoteProviderStore $store,
        private readonly RemoteProviderRegistry $registry,
        private readonly RmmAuditInterface $audit,
        private readonly ?RmmSettings $settings = null,
    ) {
    }

    public function setClientProvider(RmmPrincipal $who, int $clientId, ?string $provider): ActionResult
    {
        $denied = $this->authz->check($who->userId, RmmAbility::ADMIN, 0, false);
        if ($denied !== null) {
            $this->audit->record('Remote Provider Denied', $this->label($who) . " was denied a change of the remote access provider for client $clientId: $denied", max(0, $clientId), 0);

            return ActionResult::fail(403, 'forbidden', $denied);
        }
        if ($clientId <= 0 || ($provider !== null && !$this->registry->has($provider))) {
            return ActionResult::fail(422, 'invalid', 'The client or the provider is not valid.');
        }
        if ($provider !== null && $provider !== RemoteProviderResolver::DEFAULT_PROVIDER && ($this->settings === null || !$this->settings->featureOn(RemoteProviderResolver::FEATURE))) {
            return ActionResult::fail(409, 'feature_disabled', 'Remote access providers other than MeshCentral are switched off. An administrator has to turn the remote_providers switch on first.');
        }
        $old = $this->store->clientProvider($clientId);
        $this->audit->record('Remote Provider Changed', $this->label($who) . " changed the remote access provider for client $clientId: '" . ($old ?? 'default') . "' -> '" . ($provider ?? 'default') . "'", $clientId, 0);
        if (!$this->store->setClientProvider($clientId, $provider, $who->userId)) {
            $this->audit->record('Remote Provider Failed', $this->label($who) . " change of the remote access provider for client $clientId was refused by the store", $clientId, 0);

            return ActionResult::fail(422, 'invalid', 'The value was not accepted.');
        }

        return ActionResult::ok('Saved.', 200, 'saved', ['setting' => 'client_provider', 'old' => $old, 'new' => $provider]);
    }

    private function label(RmmPrincipal $who): string
    {
        $n = trim((string) preg_replace('/[^\p{L}\p{N} ._@-]/u', '', $who->userName));

        return 'user ' . $who->userId . ' (' . ($n === '' ? 'unnamed' : mb_substr($n, 0, 60)) . ')';
    }
}
