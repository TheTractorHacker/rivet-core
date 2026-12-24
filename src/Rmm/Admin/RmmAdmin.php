<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Admin;

use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmAuthorizer;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Binaries\BinaryStore;
use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Contracts\SecretBoxInterface;
use RivetCore\Rmm\Device\DeviceRepository;
use RivetCore\Rmm\Http\RmmResponse;
use RivetCore\Rmm\Technician\ActionResult;
use RivetCore\Rmm\Installer\InstallerFormat;
use RivetCore\Rmm\Installer\InstallerService;
use RivetCore\Rmm\Mesh\MeshAgentSettings;
use RivetCore\Rmm\Mesh\MeshService;
use RivetCore\Rmm\RmmProtocol;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\AgentOs;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Rmm\Update\UpdateService;

/**
 * The validated administration operations the edition's settings page calls: module settings (switch, intervals, limits, check
 * schedule, CA certificate, sub-switches and capacity limits), the MeshCentral settings, the signing key, agent binaries, releases and
 * rings, and installers. The edition renders the form and the flash message and keeps its CSRF and session rules; every rule that decides
 * whether a value is acceptable lives here, so no edition writes SQL against endpoint_agent_*.
 *
 * Every method authorizes the principal itself (ability `rmm.admin`, `rmm.binary.publish` or `rmm.token.manage`), works while the module
 * is switched off (turning it on is one of the operations) and returns an {@see \RivetCore\Rmm\Technician\ActionResult}. Nothing is
 * written when validation fails. Whenever a mirrored setting changes, the zero-database state file follows (RmmSettings does that).
 * The `rmm.binary.publish` operations (binaries, releases, MSI templates, release signature and rollover) also refuse a caller limited to
 * some clients (TEN-3): what they change reaches every client.
 *
 * @api
 */
final class RmmAdmin
{
    /** Sub-switch presets offered when the master is switched on for the first time (design 12.1). */
    public const FEATURE_PRESETS = [
        'light' => ['monitoring' => true, 'updates' => true],
        'standard' => ['monitoring' => true, 'metrics' => true, 'jobs' => true, 'remote' => true, 'updates' => true],
    ];

    public const KEY_ROTATED_WARNING = 'A new signing key was generated. Agents trust the key they received at enrollment, so every device must re-enroll (Rotate credential) before it accepts jobs again.';

    public function __construct(
        private readonly Sql $sql,
        private readonly RmmSettings $settings,
        private readonly SecretBoxInterface $box,
        private readonly RmmAuthorizer $authz,
        private readonly BinaryStore $binaries,
        private readonly UpdateService $updates,
        private readonly MeshService $mesh,
        private readonly InstallerService $installers,
        private readonly DeviceRepository $devices,
        private readonly RmmAuditInterface $audit,
        private readonly ?MeshAgentSettings $meshSettings = null,
    ) {
    }

    // ------------------------------------------------------------------ settings

    /**
     * Save the settings form. Only the keys present are touched; whole numbers are clamped to their range, anything else invalid refuses
     * the whole save. `ca_pem` is normalised here (pasted PEM text; empty clears it). `enabled` switches the module (the first switch-on
     * mints the signing key and the integration row). `features_json` / `limits_json` take JSON text or arrays.
     *
     * @param array<string,mixed> $in column => value, see {@see RmmSettings::update()}
     */
    public function saveSettings(RmmPrincipal $by, array $in): ActionResult
    {
        if (($d = $this->deny($by, RmmAbility::ADMIN)) !== null) {
            return $d;
        }
        if (array_key_exists('ca_pem', $in)) {
            [$pem, $err] = InstallerService::normalizeCa(is_scalar($in['ca_pem']) ? (string) $in['ca_pem'] : '');
            if ($err !== null) {
                return ActionResult::fail(422, 'invalid', $err, ['errors' => [$err]]);
            }
            $in['ca_pem'] = $pem;
        }
        try {
            $errors = $this->settings->update($in);
        } catch (\RuntimeException $e) {
            return self::sealFailed();
        }
        if ($errors !== []) {
            return ActionResult::fail(422, 'invalid', implode(' ', $errors), ['errors' => $errors]);
        }
        $on = $this->settings->enabled();
        $this->audit->record('Settings', "{$by->userName} edited the endpoint agent settings (" . ($on ? 'on' : 'off') . ')', 0, 0);

        return ActionResult::ok('Endpoint agent settings saved.', 200, 'saved', ['enabled' => $on]);
    }

    /** Switch the module on (mints the signing key and the integration row the first time). */
    public function enable(RmmPrincipal $by): ActionResult
    {
        if (($d = $this->deny($by, RmmAbility::ADMIN)) !== null) {
            return $d;
        }
        try {
            $this->settings->enable();
        } catch (\RuntimeException $e) {
            return self::sealFailed();
        }
        $this->audit->record('Settings', "{$by->userName} switched the endpoint agent on", 0, 0);

        return ActionResult::ok('Endpoint agent switched on.', 200, 'enabled');
    }

    /** Switch the module off. Nothing is deleted; devices keep their credentials and come back by themselves when it is switched on again. */
    public function disable(RmmPrincipal $by): ActionResult
    {
        if (($d = $this->deny($by, RmmAbility::ADMIN)) !== null) {
            return $d;
        }
        $this->settings->disable();
        $this->audit->record('Settings', "{$by->userName} switched the endpoint agent off", 0, 0);

        return ActionResult::ok('Endpoint agent switched off. Nothing was deleted.', 200, 'disabled');
    }

    /**
     * Set the sub-switches from a preset (`light`, `standard`) or back to today's behaviour (`legacy`: monitoring, metrics, jobs and
     * updates on, remote following the MeshCentral switch). No preset turns remote sessions back on after an administrator switched them off.
     */
    public function applyFeaturePreset(RmmPrincipal $by, string $preset): ActionResult
    {
        if (($d = $this->deny($by, RmmAbility::ADMIN)) !== null) {
            return $d;
        }
        if ($preset !== 'legacy' && !isset(self::FEATURE_PRESETS[$preset])) {
            return ActionResult::fail(422, 'invalid', 'Unknown preset. Choose light, standard or legacy.');
        }
        $list = $preset === 'legacy' ? null : self::FEATURE_PRESETS[$preset];
        if ($list !== null && !$this->settings->remoteSessionsOn()) {
            unset($list['remote']);   // remote sessions that an administrator switched off come back only by that switch, never with a preset
        }
        $errors = $this->settings->update(['features_json' => $list]);
        if ($errors !== []) {
            return ActionResult::fail(422, 'invalid', implode(' ', $errors), ['errors' => $errors]);
        }
        $this->audit->record('Settings', "{$by->userName} applied the '$preset' feature preset to the endpoint agent", 0, 0);

        return ActionResult::ok('Features updated.', 200, 'saved', ['features' => $this->settings->features()]);
    }

    // ------------------------------------------------------------------ MeshCentral settings

    /**
     * Save the MeshCentral settings (and optionally test the connection). `mesh_login_key` is write-only: empty keeps the stored key.
     *
     * The optional agent-install settings ride along when present: `mesh_group_id`, `mesh_server_cert_pin`, `mesh_auto_map_overwrite`, `mesh_agent_ids`,
     * `mesh_install_args`, `mesh_hide`, `mesh_hide_tools` (see {@see MeshAgentSettings}); they are validated first and nothing is written when any of them is invalid. `mesh_probe_pin`
     * (true) reads the server's certificate and returns a proposed pin in `pin_probe` WITHOUT saving it.
     *
     * @param array<string,mixed> $in mesh_enabled, mesh_url, mesh_domain, mesh_account_template, mesh_policy, mesh_token_ttl_s, mesh_token_ttl_exact (optional, CORE-DS-39), mesh_login_key, and the install settings above
     * @return ActionResult data: `probe` (null when MeshCentral answered, otherwise the error text) when $test is set and a URL is saved
     */
    public function saveMesh(RmmPrincipal $by, array $in, bool $test = false): ActionResult
    {
        if (($d = $this->deny($by, RmmAbility::ADMIN)) !== null) {
            return $d;
        }
        $url = trim(is_scalar($in['mesh_url'] ?? null) ? (string) $in['mesh_url'] : '');
        $norm = $url === '' ? '' : $this->mesh->normalizeUrl($url);
        if ($norm === null) {
            return ActionResult::fail(422, 'invalid', 'The MeshCentral address must be a plain https:// address without credentials or a query.');
        }
        $domain = trim(is_scalar($in['mesh_domain'] ?? null) ? (string) $in['mesh_domain'] : '');
        $account = trim(is_scalar($in['mesh_account_template'] ?? null) ? (string) $in['mesh_account_template'] : RmmProtocol::MESH_DEFAULT_ACCOUNT_TEMPLATE);
        if (preg_match('/^[A-Za-z0-9._{}-]{1,100}$/D', $account) !== 1 || ($domain !== '' && preg_match('/^[A-Za-z0-9._-]{1,100}$/D', $domain) !== 1)) {
            return ActionResult::fail(422, 'invalid', 'The MeshCentral domain and account name may only contain letters, digits and . _ -');
        }
        if (\RivetCore\Rmm\Mesh\MeshCookie::usesDisplayName($account)) {
            return ActionResult::fail(422, 'invalid', 'The MeshCentral account name may not use {username}: it is the technician\'s editable display name, so a technician could rename themselves into another Mesh account. Use {user_id} (for example rivetit-{user_id}).');
        }
        $policy = $in['mesh_policy'] ?? 'unattended';
        $ttl = $in['mesh_token_ttl_s'] ?? RmmSettings::MESH_TOKEN_TTL_DEFAULT_S;
        $vals = [
            'mesh_enabled' => !empty($in['mesh_enabled']) ? 1 : 0,
            'mesh_url' => $norm,
            'mesh_domain' => $domain,
            'mesh_account_template' => $account,
            'mesh_policy' => in_array($policy, ['unattended', 'attended', 'both'], true) ? $policy : 'unattended',
            'mesh_token_ttl_s' => is_numeric($ttl) ? max(RmmSettings::MESH_TOKEN_TTL_MIN_S, min(RmmSettings::MESH_TOKEN_TTL_MAX_S, (int) $ttl)) : RmmSettings::MESH_TOKEN_TTL_DEFAULT_S,
        ];
        if (array_key_exists('mesh_token_ttl_exact', $in)) {
            $vals['mesh_token_ttl_exact'] = !empty($in['mesh_token_ttl_exact']) ? 1 : 0;   // CORE-DS-39 (opt-in): honour the lifetime exactly, a 300 s one included
        }
        $key = trim(is_scalar($in['mesh_login_key'] ?? null) ? (string) $in['mesh_login_key'] : '');
        if ($key !== '') {
            if (preg_match('/^[0-9a-fA-F]{64,}$/D', $key) !== 1) {
                return ActionResult::fail(422, 'invalid', 'The login token key is the long hex string printed by "meshcentral --loginTokenKey".');
            }
            try {
                $vals['mesh_login_key_enc'] = $this->box->encrypt(strtolower($key));
            } catch (\RuntimeException $e) {
                return self::sealFailed();
            }
        }
        $install = [];
        $warnings = [];
        if ($vals['mesh_enabled'] === 1 && !str_contains($account, '{user_id}')) {
            // One shared Mesh account means every technician is the same Mesh user: Core's per-ability and per-client limits do not bind the Mesh session (CORE-12).
            $warnings[] = 'The MeshCentral account name has no {user_id}, so every technician signs in to the same Mesh account. Use a per-technician account and give each Mesh account rights only to the device groups of the clients that technician may reach; Core cannot enforce that inside MeshCentral.';
        }
        if ($this->meshSettings !== null) {
            $install = array_intersect_key($in, array_flip(['mesh_group_id', 'mesh_server_cert_pin', 'mesh_auto_map_overwrite', 'mesh_agent_ids', 'mesh_install_args', 'mesh_hide', 'mesh_hide_tools']));
            if ($install !== []) {
                $errors = $this->meshSettings->update($install, $by->userId, $norm);
                if ($errors !== []) {
                    return ActionResult::fail(422, 'invalid', implode(' ', $errors));
                }
                $warnings = array_merge($warnings, $this->meshSettings->lastWarnings());
            }
        }
        $this->settings->set($vals);
        $this->audit->record('Settings', "{$by->userName} edited the MeshCentral settings for the endpoint agent" . ($key !== '' ? ' (login key replaced)' : '')
            . ($install !== [] ? ' and the Mesh agent install settings (' . implode(', ', array_keys($install)) . ')' : ''), 0, 0);
        $extra = [];
        if ($warnings !== []) {
            $extra['warnings'] = $warnings;
        }
        if (!empty($in['mesh_probe_pin']) && $norm !== '') {
            $extra['pin_probe'] = $this->mesh->probePin($norm);
        }
        if ($test && $norm !== '') {
            $err = $this->mesh->probe($norm);

            return $err === null ? ActionResult::ok('MeshCentral answered.', 200, 'ok', ['probe' => null] + $extra) : ActionResult::fail(503, 'mesh_unavailable', $err, ['probe' => $err, 'saved' => true] + $extra);
        }

        return ActionResult::ok('MeshCentral settings saved.', 200, 'saved', ['probe' => null] + $extra);
    }

    // ------------------------------------------------------------------ signing key

    /**
     * Mint a new instance signing key. Agents trust the key they received at enrollment, so EVERY enrolled device must re-enroll before
     * it accepts jobs or updates again: the result carries that warning and the number of live devices affected.
     */
    public function rotateSigningKey(RmmPrincipal $by): ActionResult
    {
        if (($d = $this->deny($by, RmmAbility::ADMIN)) !== null) {
            return $d;
        }
        try {
            $kid = $this->settings->generateSigningKey();
        } catch (\RuntimeException $e) {
            return self::sealFailed();
        }
        $affected = $this->devices->liveCount();
        $this->audit->record('Settings', "{$by->userName} rotated the endpoint agent signing key (new key id $kid)", 0, 0);

        return ActionResult::ok(self::KEY_ROTATED_WARNING, 200, 'rotated', ['key_id' => $kid, 'devices_to_reenroll' => $affected, 'warning' => true]);
    }

    /**
     * What an administrator may see about the signing key: ids and dates, never key material.
     *
     * @return array{set:bool,key_id:string,public_key:string,created_at:?string,algorithm:string,devices_bound:int}
     */
    public function keyFacts(): array
    {
        $c = $this->settings->get(true);
        $set = (string) $c['signing_public_key'] !== '' && !empty($c['signing_private_key_enc']);

        return ['set' => $set, 'key_id' => (string) $c['signing_key_id'], 'public_key' => (string) $c['signing_public_key'],
            'created_at' => Sql::iso($c['signing_key_created_at'] === null ? null : (string) $c['signing_key_created_at']), 'algorithm' => 'ed25519',
            'devices_bound' => $this->devices->liveCount()];
    }

    // ------------------------------------------------------------------ binaries, releases and rings

    /**
     * Publish an uploaded agent executable (the edition has already verified it is an uploaded file).
     *
     * `$opts['os']` is `windows` (default; a PE executable) or `linux` (an ELF executable); the file must match it (1.0.0-rc.30).
     *
     * @param array{activate?:bool,release_ring?:?string,rollout_pct?:int,notes?:string,os?:string,release_signature?:string} $opts `release_signature`: the offline release signature (CORE-DS-26)
     * @return ActionResult data: `binary` row on success
     */
    public function uploadBinary(RmmPrincipal $by, string $tmpPath, string $version, string $arch, array $opts = []): ActionResult
    {
        if (($d = $this->deny($by, RmmAbility::BINARY_PUBLISH) ?? $this->fleetWide($by)) !== null) {
            return $d;
        }
        $ring = (string) ($opts['release_ring'] ?? '');
        $opts['release_ring'] = in_array($ring, RmmProtocol::RINGS, true) ? $ring : null;
        // CRR-11: a release signature that cannot be stored is refused BEFORE the binary is published (it could otherwise become current or reach a ring), and the refusal is audited
        if (is_string($opts['release_signature'] ?? null) && $opts['release_signature'] !== '' && ($why = UpdateService::releaseSignatureProblem($opts['release_signature'])) !== null) {
            $this->audit->record('Binary Upload Refused', "{$by->userName} tried to upload agent binary " . trim($version) . " ($arch) with a malformed release signature; nothing was published", 0, 0);

            return ActionResult::fail(422, 'invalid', "Nothing was published: $why");
        }
        try {
            $res = $this->binaries->publish($tmpPath, trim($version), $arch, $by->userId, $opts);
        } catch (\RuntimeException $e) {
            return ActionResult::fail(500, 'internal', $e->getMessage());
        }
        if (!$res['ok'] || !isset($res['binary'])) {
            return ActionResult::fail(422, 'invalid', (string) ($res['error'] ?? 'The binary could not be published.'));
        }
        $b = $res['binary'];
        if (is_string($opts['release_signature'] ?? null) && $opts['release_signature'] !== '' && ($why = $this->updates->setReleaseSignature((int) $b['binary_id'], $opts['release_signature'])) !== null) {
            $this->audit->record('Binary Uploaded', "{$by->userName} uploaded agent binary {$b['version']} ({$b['arch']}); its release signature was not stored: $why", 0, 0);

            return ActionResult::fail(422, 'invalid', "The binary was stored, but its release signature was not: $why");   // CORE-DS-26
        }
        $this->audit->record('Binary Uploaded', "{$by->userName} uploaded agent binary {$b['version']} ({$b['arch']}, " . AgentOs::ofRow($b) . ", sha256 {$b['sha256']}, {$b['size_bytes']} bytes)"
            . ((int) $b['is_current'] === 1 ? ' and made it current' : '') . ($opts['release_ring'] !== null ? " and offered it to the {$opts['release_ring']} ring" : ''), 0, 0);

        return ActionResult::ok('Agent binary ' . $b['version'] . ' (' . $b['arch'] . ', ' . AgentOs::ofRow($b) . ') stored. SHA-256 ' . $b['sha256'] . '.', 200, 'stored', ['binary' => $b, 'created' => (bool) ($res['created'] ?? false)]);
    }

    /**
     * Publish an uploaded MSI template (the edition has already verified it is an uploaded file): a Windows Installer package the server stamps per client when an
     * administrator picks `msi`. Validated by {@see \RivetCore\Rmm\Binaries\MsiInspector} (OLE compound file, size window, not already stamped, platform from the summary
     * information when it can be read). Needs the same ability as publishing an agent executable.
     *
     * @param array{activate?:bool} $opts
     * @return ActionResult data: `template` row on success
     */
    public function uploadMsiTemplate(RmmPrincipal $by, string $tmpPath, string $version, string $arch, array $opts = []): ActionResult
    {
        if (($d = $this->deny($by, RmmAbility::BINARY_PUBLISH) ?? $this->fleetWide($by)) !== null) {
            return $d;
        }
        try {
            $res = $this->binaries->publishMsi($tmpPath, trim($version), $arch, $by->userId, $opts);
        } catch (\RuntimeException $e) {
            return ActionResult::fail(500, 'internal', $e->getMessage());
        }
        if (!$res['ok'] || !isset($res['template'])) {
            return ActionResult::fail(422, 'invalid', (string) ($res['error'] ?? 'The MSI template could not be published.'));
        }
        $t = $res['template'];
        $this->audit->record('MSI Template Uploaded', "{$by->userName} uploaded MSI template {$t['version']} ({$t['arch']}, architecture from the {$t['arch_source']}, sha256 {$t['sha256']}, {$t['size_bytes']} bytes)"
            . ((int) $t['is_current'] === 1 ? ' and made it current' : ''), 0, 0);

        return ActionResult::ok('MSI template ' . $t['version'] . ' (' . $t['arch'] . ') stored. SHA-256 ' . $t['sha256'] . '.', 200, 'stored', ['template' => $t, 'created' => (bool) ($res['created'] ?? false)]);
    }

    /**
     * Change one stored MSI template.
     *
     * @param string $action make_current | deactivate | activate
     */
    public function msiTemplateAction(RmmPrincipal $by, int $templateId, string $action): ActionResult
    {
        if (($d = $this->deny($by, RmmAbility::BINARY_PUBLISH) ?? $this->fleetWide($by)) !== null) {
            return $d;
        }
        $t = $this->sql->one('SELECT * FROM endpoint_agent_msi_templates WHERE template_id = ?', [$templateId]);
        if ($t === null) {
            return ActionResult::fail(404, 'not_found', 'Nothing changed.');
        }
        if ($action === 'make_current' && (int) $t['active'] === 1) {
            $done = $this->binaries->setCurrentMsi($templateId);
            $msg = 'This template is now the one new MSI installers are built from.';
        } elseif ($action === 'deactivate') {
            $done = $this->binaries->deactivateMsi($templateId);
            $msg = 'MSI template deactivated: it is no longer used for installers. The file is kept.';
        } elseif ($action === 'activate') {
            $done = $this->binaries->activateMsi($templateId);
            $msg = 'MSI template reactivated.';
        } else {
            return ActionResult::fail(422, 'invalid', 'Nothing changed.');
        }
        if (!$done) {
            return ActionResult::fail(409, 'conflict', $msg);
        }
        $this->audit->record('MSI Template Changed', "{$by->userName} ran '$action' on MSI template #$templateId ({$t['version']} {$t['arch']})", 0, 0);

        return ActionResult::ok($msg);
    }

    /**
     * CORE-DS-26: attach the offline release signature to a stored binary (when it was uploaded without one).
     */
    public function setReleaseSignature(RmmPrincipal $by, int $binaryId, string $signatureB64): ActionResult
    {
        if (($d = $this->deny($by, RmmAbility::BINARY_PUBLISH) ?? $this->fleetWide($by)) !== null) {
            return $d;
        }
        if (($why = $this->updates->setReleaseSignature($binaryId, $signatureB64)) !== null) {
            return ActionResult::fail(422, 'invalid', $why);
        }
        $this->audit->record('Release Signature Stored', "{$by->userName} stored the release signature of binary #$binaryId", 0, 0);

        return ActionResult::ok('Stored.');
    }

    /**
     * CORE-DS-26: store (or clear, with an empty string) the signed release-key rollover message relayed to agents.
     */
    public function setReleaseRollover(RmmPrincipal $by, string $json): ActionResult
    {
        if (($d = $this->deny($by, RmmAbility::BINARY_PUBLISH) ?? $this->fleetWide($by)) !== null) {
            return $d;
        }
        if (($why = $this->updates->setReleaseRollover($json)) !== null) {
            return ActionResult::fail(422, 'invalid', $why);
        }
        $this->audit->record('Release Rollover Stored', "{$by->userName} " . ($json === '' ? 'cleared' : 'stored') . ' the release key rollover message', 0, 0);

        return ActionResult::ok('Saved.');
    }

    /**
     * Change one stored binary.
     *
     * @param string $action make_current | deactivate | activate | offer_update (needs $ring and $pct)
     */
    public function binaryAction(RmmPrincipal $by, int $binaryId, string $action, string $ring = 'pilot', int $pct = 10): ActionResult
    {
        if (($d = $this->deny($by, RmmAbility::BINARY_PUBLISH) ?? $this->fleetWide($by)) !== null) {
            return $d;
        }
        $b = $this->sql->one('SELECT * FROM endpoint_agent_binaries WHERE binary_id = ?', [$binaryId]);
        if ($b === null) {
            return ActionResult::fail(404, 'not_found', 'Nothing changed.');
        }
        if ($action === 'make_current' && (int) $b['active'] === 1) {
            $done = $this->binaries->setCurrent($binaryId);
            $msg = 'This binary is now the one new installers are built from.';
        } elseif ($action === 'deactivate') {
            $done = $this->binaries->deactivate($binaryId);
            $msg = 'Binary deactivated: it is no longer used for installers or offered as an update. The file is kept.';
        } elseif ($action === 'activate') {
            $done = $this->binaries->activate($binaryId);
            $msg = 'Binary reactivated. Offer it as an update again if you want devices to receive it.';
        } elseif ($action === 'offer_update') {
            $e = $this->binaries->publishRelease($binaryId, $ring, $pct, '', $by->userId);
            $done = $e === null;
            $msg = $e ?? 'Offered to enrolled agents. Adjust the rollout under Agent updates and rings.';
        } else {
            return ActionResult::fail(422, 'invalid', 'Nothing changed.');
        }
        if (!$done) {
            return ActionResult::fail($action === 'offer_update' ? 422 : 409, $action === 'offer_update' ? 'invalid' : 'conflict', $msg);
        }
        $this->audit->record('Binary Changed', "{$by->userName} ran '$action' on agent binary #$binaryId ({$b['version']} {$b['arch']})", 0, 0);

        return ActionResult::ok($msg);
    }

    /** Offer a package hosted elsewhere (a legacy manual release). */
    public function addExternalRelease(RmmPrincipal $by, string $version, string $url, string $sha256, string $minVersion, string $ring, int $pct, string $notes, string $os = AgentOs::WINDOWS): ActionResult
    {
        if (($d = $this->deny($by, RmmAbility::BINARY_PUBLISH) ?? $this->fleetWide($by)) !== null) {
            return $d;
        }
        $err = $this->updates->addRelease(trim($version), trim($url), trim($sha256), trim($minVersion) !== '' ? trim($minVersion) : '0.0.0', $ring, $pct, trim($notes), $by->userId, $os);

        return $err === null ? ActionResult::ok('Release saved.') : ActionResult::fail(422, 'invalid', $err);
    }

    /**
     * Let devices offer a version again after an update failure skip-listed it (rc.30). `$deviceId` null means every device; `$version` null clears the whole update
     * state of the device(s), a version removes just that one; `$os` limits it to devices of that operating system.
     *
     * @return ActionResult data: `devices` number of devices changed
     */
    public function clearUpdateFailures(RmmPrincipal $by, ?int $deviceId = null, ?string $version = null, ?string $os = null): ActionResult
    {
        if (($d = $this->deny($by, RmmAbility::BINARY_PUBLISH)) !== null) {
            return $d;
        }
        if ($version !== null && !RmmProtocol::matches(RmmProtocol::AGENT_VERSION_RE, $version)) {
            return ActionResult::fail(422, 'invalid', 'The version must look like 1.2.3.');
        }
        if ($os !== null && AgentOs::normalize($os) === null) {
            return ActionResult::fail(422, 'invalid', 'The platform must be windows or linux.');
        }
        // TEN-5: a caller limited to some clients clears the update state of a device of his own, never of another client's device or of every device.
        $visible = $this->authz->visibleClientIds($by->userId);
        if ($visible !== null) {
            if ($deviceId === null) {
                return ActionResult::fail(403, 'forbidden', 'Clearing every device reaches every client; ask an administrator whose access is not limited to some clients.');
            }
            $dev = $this->devices->find($deviceId);
            if ($dev === null || !in_array((int) $dev['client_id'], $visible, true)) {
                return ActionResult::fail(404, 'not_found', 'Device not found.');
            }
        }
        $n = $this->updates->clearUpdateFailures($deviceId, $version, $os === null ? null : AgentOs::normalize($os));
        $this->audit->record('Agent Update Failures Cleared', "{$by->userName} cleared update failures (device " . ($deviceId ?? 'all') . ', version ' . ($version ?? 'all') . ", $n changed)", 0, 0);

        return ActionResult::ok("Update failures cleared on $n device(s).", 200, 'cleared', ['devices' => $n]);
    }

    /** Change the rollout percentage and the active flag of a release (0 pauses a rollout, inactive withdraws it). */
    public function updateRelease(RmmPrincipal $by, int $releaseId, int $pct, bool $active): ActionResult
    {
        if (($d = $this->deny($by, RmmAbility::BINARY_PUBLISH) ?? $this->fleetWide($by)) !== null) {
            return $d;
        }
        if (!$this->binaries->updateRelease($releaseId, $pct, $active)) {
            return ActionResult::fail(404, 'not_found', 'No such release.');
        }
        $this->audit->record('Release Updated', "{$by->userName} changed rollout of agent release #$releaseId", 0, 0);

        return ActionResult::ok('Release updated.');
    }

    // ------------------------------------------------------------------ installers

    /**
     * The administrator's "download installer": an audited enrollment token and the stamped installer as a download.
     *
     * @param list<int> $appIds catalog apps ticked to install with the agent (needs `rmm.software.deploy` for the client)
     * @param string $deviceType 'auto' (default: detect) or a label of {@see \RivetCore\Rmm\Assets\DeviceTypeClassifier::LABELS}; kept server-side by token, passed to RmmAssetsInterface::createForDevice as `asset_type_hint`
     * @param bool $managedExternally the machines this installer enrolls are already managed by another RMM or patch tool: they start with Core automation disabled (see {@see InstallerService::issue()}); stored by token
     * @return ActionResult data: `download` (an {@see RmmResponse}) on success; on a refusal the message says why and no token is left behind
     */
    public function downloadInstaller(RmmPrincipal $by, int $clientId, int $locationId, string $ring, int $ttlHours, int $maxUses, string $label, string $arch, bool $installMeshAgent = false, string $format = InstallerFormat::EXE, array $appIds = [], string $deviceType = 'auto', bool $managedExternally = false): ActionResult
    {
        if (($d = $this->deny($by, RmmAbility::TOKEN_MANAGE, $clientId)) !== null) {
            return $d;
        }
        // Ticking apps to install with the agent is a software decision: it needs rmm.software.deploy for that client, on top of the right to issue an installer.
        if ($appIds !== [] && ($d = $this->deny($by, RmmAbility::SOFTWARE_DEPLOY, $clientId)) !== null) {
            return $d;
        }
        $out = $this->installers->issueDownload($clientId, $locationId, $ring, $ttlHours, $maxUses, trim($label), $arch, $by->userId, $by->userName, $installMeshAgent, $format, $appIds, $deviceType, $managedExternally);
        if (is_string($out)) {
            return ActionResult::fail(422, 'invalid', $out);
        }

        return ActionResult::ok('Installer ready.', 200, 'ok', ['download' => $out, 'mesh_after_approval' => $installMeshAgent]);
    }

    /**
     * "Show deployment commands": an audited enrollment token plus ready-to-paste commands (the token is shown once).
     *
     * @param list<int> $appIds catalog apps ticked to install with the agent (needs `rmm.software.deploy` for the client)
     * @param string $deviceType 'auto' (default: detect) or a label of {@see \RivetCore\Rmm\Assets\DeviceTypeClassifier::LABELS}; kept server-side by token, passed to RmmAssetsInterface::createForDevice as `asset_type_hint`
     * @param bool $managedExternally see {@see downloadInstaller()}
     * @return ActionResult data: `token` (row), `token_plain`, `commands` (see {@see InstallerService::deploymentCommands()})
     */
    public function deploymentCommands(RmmPrincipal $by, int $clientId, int $locationId, string $ring, int $ttlHours, int $maxUses, string $label, string $arch, bool $installMeshAgent = false, string $format = InstallerFormat::EXE, array $appIds = [], string $deviceType = 'auto', bool $managedExternally = false): ActionResult
    {
        if (($d = $this->deny($by, RmmAbility::TOKEN_MANAGE, $clientId)) !== null) {
            return $d;
        }
        if ($appIds !== [] && ($d = $this->deny($by, RmmAbility::SOFTWARE_DEPLOY, $clientId)) !== null) {
            return $d;
        }
        $r = $this->installers->issue($clientId, $locationId, $ring, $ttlHours, $maxUses, trim($label), $arch, $by->userId, $by->userName, $installMeshAgent, $format, $appIds, $deviceType, $managedExternally);
        if (!$r['ok'] || !isset($r['token'], $r['token_plain'], $r['department'])) {
            return ActionResult::fail(422, 'invalid', (string) ($r['error'] ?? 'The installer could not be created.'));
        }
        $commands = $this->installers->deploymentCommands(['token' => $r['token'], 'token_plain' => $r['token_plain'], 'department' => $r['department']], $arch, $installMeshAgent, $format);

        return ActionResult::ok('Enrollment token created. Copy the commands now: the token is shown only once.', 201, 'created',
            ['token' => $r['token'], 'token_plain' => $r['token_plain'], 'commands' => $commands, 'department' => $r['department'], 'mesh_after_approval' => $installMeshAgent]);
    }

    // ------------------------------------------------------------------

    /** The answer when the edition's SecretBox cannot encrypt (typically no encryption key configured); nothing was written. */
    private static function sealFailed(): ActionResult
    {
        return ActionResult::fail(500, 'secret_box_unavailable', 'The signing key could not be created because secrets cannot be encrypted on this server (is the encryption key configured?). Nothing was changed.');
    }

    private function deny(RmmPrincipal $by, string $ability, int $clientId = 0, bool $requireEnabled = false): ?ActionResult
    {
        $denied = $this->authz->check($by->userId, $ability, $clientId, $requireEnabled);

        return $denied === null ? null : ActionResult::fail(403, 'forbidden', $denied);
    }

    /**
     * TEN-3 (red team 2026-11-21 NEW-2): agent binaries, releases, rings, MSI templates, release signatures and the release-key rollover reach every device and every
     * installer of every client, so a caller whose access is limited to some clients may not change them, whatever abilities his role carries (the ability
     * check alone asks for client 0, which is inside every scope). Same rule as {@see clearUpdateFailures()} with no device.
     */
    private function fleetWide(RmmPrincipal $by): ?ActionResult
    {
        return $this->authz->visibleClientIds($by->userId) === null ? null
            : ActionResult::fail(403, 'forbidden', 'Agent binaries, releases and installer templates reach every client; ask an administrator whose access is not limited to some clients.');
    }
}
