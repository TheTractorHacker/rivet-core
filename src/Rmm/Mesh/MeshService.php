<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Mesh;

use RivetCore\Rmm\Contracts\SecretBoxInterface;
use RivetCore\Rmm\Device\DeviceRepository;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Webhooks\UrlPolicy;

/**
 * MeshCentral remote access: URL validation, node-id validation, the reachability probe and the launch of one remote session.
 *
 * AUTH MODEL. MeshCentral supports "login tokens" for embedding it in another application: the server holds one loginTokenKey, an
 * integrator builds a token for a MeshCentral user from that key and opens `https://<server>/?login=<token>` (see {@see MeshCookie}).
 * Because that key can sign in as ANY MeshCentral user it is stored encrypted (SecretBoxInterface) and is used only to impersonate ONE
 * limited MeshCentral account chosen by the administrator (default "rivetit-support"). The token is minted at the moment of the click and
 * is never stored or logged; only a random session id is.
 *
 * The probe goes through the injected {@see UrlPolicy}: an address that resolves to a private, loopback, link-local or metadata
 * address is refused unless the policy allows it, and the connection is pinned to the vetted addresses (no DNS rebinding).
 *
 * This service could not be exercised against a real MeshCentral server, only against tests/Support/MockMeshCentral.php (see
 * docs/modules/rmm.md, "What is verified").
 *
 * @api
 */
final class MeshService
{
    /** The Mesh views a launch can open (MeshCentral's `viewmode` values). Verified against MeshCentral's own URL scheme, not against a live server: see docs/modules/rmm.md. */
    public const VIEWMODES = ['desktop' => 11, 'terminal' => 12, 'files' => 13];
    public const PROBE_TIMEOUT_S = 4;
    public const PROBE_CONNECT_TIMEOUT_S = 3;
    public const POLICY_REFUSAL = 'The MeshCentral address is not allowed by the network policy (see Administration > Webhooks > Internal network access).';
    public const UNREACHABLE = 'MeshCentral did not answer (timeout or error). Try again in a moment; if it keeps failing, check the MeshCentral server.';

    /**
     * @param bool $allowInsecureHttp accept an http:// MeshCentral address (loopback test servers only, never production)
     */
    public function __construct(
        private readonly Sql $sql,
        private readonly RmmSettings $settings,
        private readonly DeviceRepository $devices,
        private readonly SecretBoxInterface $box,
        private readonly UrlPolicy $urlPolicy,
        private readonly bool $allowInsecureHttp = false,
        private readonly ?MeshAgentSettings $viewSettings = null,
    ) {
    }

    public static function validNodeId(string $id): bool
    {
        return DeviceRepository::validMeshNodeId($id);
    }

    /** Validates and normalises the MeshCentral base URL: https (http only when the module allows it), no userinfo, query or fragment. */
    public function normalizeUrl(string $url): ?string
    {
        return self::normalizeUrlWith($url, $this->allowInsecureHttp);
    }

    public static function normalizeUrlWith(string $url, bool $allowInsecureHttp): ?string
    {
        $url = rtrim(trim($url), '/');
        $p = parse_url($url);
        if ($p === false || empty($p['host']) || isset($p['user']) || isset($p['pass']) || isset($p['query']) || isset($p['fragment'])) {
            return null;
        }
        $scheme = strtolower($p['scheme'] ?? '');
        if ($scheme !== 'https' && !($scheme === 'http' && $allowInsecureHttp)) {
            return null;
        }
        if (strlen($url) > 500 || preg_match('/[\x00-\x20"<>\\\\^`{|}]/', $url) === 1) {
            return null;
        }

        return $url;
    }

    /** @internal why a launch is refused while the `remote` switch is off */
    public const SESSIONS_OFF = 'Starting remote sessions is switched off. An administrator can turn it on in the RMM remote-tools settings.';

    /** True when MeshCentral is switched on and has an address and a login key. The same test {@see self::launch()} and {@see self::consoleCredentials()} start with. */
    public function isConfigured(): bool
    {
        $cfg = $this->settings->get();

        return (int) $cfg['mesh_enabled'] === 1 && (string) $cfg['mesh_url'] !== '' && !empty($cfg['mesh_login_key_enc']);
    }

    /** The MeshCentral node mapped to a device, or null. */
    public function nodeFor(int $deviceId): ?string
    {
        $n = $this->sql->val('SELECT mesh_node_id FROM endpoint_agent_mesh_nodes WHERE device_id = ?', [$deviceId]);

        return $n === null ? null : (MeshNodeId::canonical((string) $n) ?? (string) $n);   // a row written before ids were normalised reads as canonical
    }

    /**
     * Build a launch for one device. Every precondition is enforced HERE (not in the callers) so the web handler and the REST API
     * cannot diverge. The caller has already authorized the user for this device.
     *
     * @param array<string,mixed> $dev the device row
     * @param string $view desktop (the default), terminal or files: the Mesh view the URL opens (Phase 6; the caller has already checked that the user may open it)
     * @return array{ok:bool,code:string,message:string,url?:string,session_id?:string}
     */
    public function launch(array $dev, string $username, int $userId, bool $force = false, string $view = 'desktop'): array
    {
        if (!$this->settings->remoteSessionsOn()) {
            return self::fail('feature_disabled', self::SESSIONS_OFF);
        }
        $cfg = $this->settings->get();
        if ((int) $cfg['mesh_enabled'] !== 1 || (string) $cfg['mesh_url'] === '' || empty($cfg['mesh_login_key_enc'])) {
            return self::fail('not_configured', 'Remote access through MeshCentral is not configured.');
        }
        if ($dev['revoked_at'] !== null || $dev['retired_at'] !== null) {
            return self::fail('device_retired', 'This device is retired or revoked.');
        }
        $node = $this->nodeFor((int) $dev['device_id']);
        if ($node === null) {
            return self::fail('unmapped', 'This device is not mapped to a MeshCentral node yet. An administrator can map it on the device page.');
        }
        $st = $this->devices->status($dev, $cfg);
        if ($st['state'] !== 'online' && !$force) {
            return self::fail('device_offline', 'The device has not checked in since ' . ($st['last_checkin_at'] ?? 'it was enrolled') . '. It looks offline; try again later or launch anyway.');
        }
        $base = $this->normalizeUrl((string) $cfg['mesh_url']);
        if ($base === null) {
            return self::fail('not_configured', 'The MeshCentral address is not valid.');
        }
        $health = $this->probe($base);
        if ($health !== null) {
            return self::fail('mesh_unavailable', $health);
        }
        $keyHex = $this->box->decrypt((string) $cfg['mesh_login_key_enc']);
        $domain = (string) $cfg['mesh_domain'];
        if (MeshCookie::usesDisplayName((string) $cfg['mesh_account_template'])) {
            // CORE-13: the display name is user-editable, so it must not pick the Mesh account. Fail closed until an administrator changes the template.
            return self::fail('not_configured', 'The MeshCentral account name uses {username}, which is no longer allowed (a technician could rename themselves into another Mesh account). An administrator must change it to use {user_id} in the RMM MeshCentral settings.');
        }
        $account = MeshCookie::accountName((string) $cfg['mesh_account_template'], $userId, $username);
        if ($keyHex === '' || $account === '') {
            return self::fail('not_configured', 'The MeshCentral login key or account is missing.');
        }
        $cookie = MeshCookie::login($keyHex, $domain, $account, $this->sql->time(), null, $this->tokenTtl($cfg));
        if ($cookie === null) {
            return self::fail('not_configured', 'The MeshCentral login key is not usable.');
        }

        return ['ok' => true, 'code' => 'ok', 'message' => 'Opening the remote session.', 'url' => MeshCookie::launchUrl($base, $domain, $cookie, $node, self::VIEWMODES[$view] ?? \RivetCore\Rmm\RmmProtocol::MESH_VIEWMODE, $this->viewSettings?->hideFor(isset(self::VIEWMODES[$view]) ? $view : 'desktop') ?? 0), 'session_id' => bin2hex(random_bytes(8))];
    }

    /**
     * What the Rivet Console redeem hands the console: the Mesh server (the configured address, normalised to a bare origin), the domain, the technician's account id and a
     * login cookie for it. Core's own record decides every value (`mesh_url`, `mesh_domain`, `mesh_account_template`, the technician's id and name), never the caller. No network
     * call is made (the launch already probed the server) and nothing here is stored or logged. `userid` is the cookie's `u` claim, byte for byte.
     *
     * @param bool $once add the random `once` claim (setting `console_cookie_once`)
     * @return array{ok:true,server:string,domain:string,account:string,userid:string,cookie:string}|array{ok:false,code:string}
     */
    public function consoleCredentials(int $userId, string $username, bool $once): array
    {
        $cfg = $this->settings->get();
        if ((int) $cfg['mesh_enabled'] !== 1 || (string) $cfg['mesh_url'] === '' || empty($cfg['mesh_login_key_enc'])) {
            return ['ok' => false, 'code' => 'not_configured'];
        }
        $base = $this->normalizeUrl((string) $cfg['mesh_url']);
        $p = $base === null ? false : parse_url($base);
        if ($base === null || $p === false || empty($p['scheme']) || empty($p['host'])) {
            return ['ok' => false, 'code' => 'not_configured'];
        }
        $server = $p['scheme'] . '://' . $p['host'] . (isset($p['port']) ? ':' . $p['port'] : '');
        $domain = (string) $cfg['mesh_domain'];
        $account = MeshCookie::accountName((string) $cfg['mesh_account_template'], $userId, $username);
        $keyHex = $this->box->decrypt((string) $cfg['mesh_login_key_enc']);
        if ($keyHex === '' || $account === '') {
            return ['ok' => false, 'code' => 'not_configured'];
        }
        $cookie = MeshCookie::login($keyHex, $domain, $account, $this->sql->time(), null, $this->tokenTtl($cfg), $once);
        if ($cookie === null) {
            return ['ok' => false, 'code' => 'not_configured'];
        }

        return ['ok' => true, 'server' => $server, 'domain' => $domain, 'account' => $account, 'userid' => MeshCookie::userId($domain, $account), 'cookie' => $cookie];
    }

    /** True when the configured Mesh address is https, or the module allows insecure http (the Rivet Console refuses a non-https `mesh.server`). */
    public function consoleServerAllowed(): bool
    {
        $url = trim((string) $this->settings->get()['mesh_url']);

        return $this->allowInsecureHttp || str_starts_with(strtolower($url), 'https://');
    }

    /** The MeshCentral domain id the launch uses (`mesh_domain`, empty for the default domain). */
    public function domain(): string
    {
        return (string) $this->settings->get()['mesh_domain'];
    }

    /**
     * The token lifetime to honour (CORE-3). The stored default (RmmSettings::MESH_TOKEN_TTL_DEFAULT_S, also the column default of every
     * existing install) keeps the legacy ~58 minute window so that upgrading changes nothing; any other value is honoured.
     *
     * @param array<string,mixed> $cfg
     */
    private function tokenTtl(array $cfg): ?int
    {
        $ttl = (int) ($cfg['mesh_token_ttl_s'] ?? 0);

        if ($ttl > 0 && (int) ($cfg['mesh_token_ttl_exact'] ?? 0) === 1) {
            return $ttl;   // CORE-DS-39: the administrator asked for exactly this lifetime, 300 s included
        }

        return $ttl > 0 && $ttl !== \RivetCore\Rmm\Settings\RmmSettings::MESH_TOKEN_TTL_DEFAULT_S ? $ttl : null;
    }

    /**
     * @return array{ok:bool,code:string,message:string}
     */
    private static function fail(string $code, string $message): array
    {
        return ['ok' => false, 'code' => $code, 'message' => $message];
    }

    /**
     * Reachability probe: GET `<base>/health.ashx` with the connection pinned to the addresses the network policy vetted, a short
     * timeout and no redirects. Returns an error text or null when MeshCentral answered 2xx/3xx.
     */
    public function probe(string $base): ?string
    {
        $target = null;
        try {
            $target = $this->urlPolicy->vet($base);
        } catch (\Throwable) {
            $target = null;
        }
        if ($target === null) {
            return self::POLICY_REFUSAL;
        }
        $url = rtrim($base, '/') . '/health.ashx';
        $ch = curl_init(\RivetCore\Webhooks\WebhookDispatcher::pinnedUrl($url, $target));   // the host spelling the pin is keyed on
        if ($ch === false) {
            return self::UNREACHABLE;
        }
        $opts = [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => self::PROBE_TIMEOUT_S,
            CURLOPT_CONNECTTIMEOUT => self::PROBE_CONNECT_TIMEOUT_S,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => $this->allowInsecureHttp ? (CURLPROTO_HTTP | CURLPROTO_HTTPS) : CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            // A proxy would resolve the name itself and bypass the pin: the probe always goes direct.
            CURLOPT_PROXY => '',
            CURLOPT_NOPROXY => '*',
        ];
        if ($target['ips'] !== [] && filter_var($target['host'], FILTER_VALIDATE_IP) === false) {
            $opts[CURLOPT_RESOLVE] = [$target['host'] . ':' . $target['port'] . ':' . implode(',', $target['ips'])];
        }
        curl_setopt_array($ch, $opts);
        curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $vetted = \RivetCore\Webhooks\UrlPolicy::connectedToVetted(curl_getinfo($ch, CURLINFO_PRIMARY_IP), $target);   // CORE-DS-73
        unset($ch);   // the handle is freed here (curl_close() has had no effect since PHP 8.0 and is deprecated in 8.5)

        return $vetted && $code >= 200 && $code < 400 ? null : self::UNREACHABLE;
    }

    /**
     * Read the Mesh server's certificate and propose a pin for it: the SHA-384 of the leaf certificate (DER), the form the installer checks. This is
     * trust on first use: the certificate is NOT verified here (a Mesh server usually has a self-signed one), so the administrator must compare the
     * result with the hash MeshCentral shows (My Server > Certificate hashes, or `openssl x509 -noout -fingerprint -sha384`) before saving it. The
     * connection goes through the same network policy and the same pinned addresses as {@see probe()} and always uses TLS.
     *
     * `publicly_trusted` says whether the certificate also verifies against the system trust store for that host name (a second, verified handshake): when
     * true the pin is NOT needed and should be left empty, because a public CA certificate (Let's Encrypt renews about every 60 to 90 days) changes at
     * each renewal and a pin of it would then break every new install.
     *
     * @return array{ok:bool,pin?:string,sha256?:string,subject?:string,not_after?:string,publicly_trusted?:bool,note?:string,error?:string}
     */
    public function probePin(string $base): array
    {
        $norm = self::normalizeUrlWith($base, false);
        if ($norm === null) {
            return ['ok' => false, 'error' => 'The MeshCentral address must be a plain https:// address.'];
        }
        try {
            $target = $this->urlPolicy->vet($norm);
        } catch (\Throwable) {
            $target = null;
        }
        if ($target === null) {
            return ['ok' => false, 'error' => self::POLICY_REFUSAL];
        }
        $ch = curl_init(\RivetCore\Webhooks\WebhookDispatcher::pinnedUrl(rtrim($norm, '/') . '/health.ashx', $target));
        if ($ch === false) {
            return ['ok' => false, 'error' => self::UNREACHABLE];
        }
        $opts = [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_NOBODY => true,
            CURLOPT_TIMEOUT => self::PROBE_TIMEOUT_S,
            CURLOPT_CONNECTTIMEOUT => self::PROBE_CONNECT_TIMEOUT_S,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => false,   // trust on first use: see the method comment
            CURLOPT_SSL_VERIFYHOST => 0,
            CURLOPT_CERTINFO => true,
            CURLOPT_PROXY => '',
            CURLOPT_NOPROXY => '*',
        ];
        if ($target['ips'] !== [] && filter_var($target['host'], FILTER_VALIDATE_IP) === false) {
            $opts[CURLOPT_RESOLVE] = [$target['host'] . ':' . $target['port'] . ':' . implode(',', $target['ips'])];
        }
        curl_setopt_array($ch, $opts);
        curl_exec($ch);
        $info = curl_getinfo($ch, CURLINFO_CERTINFO);
        if (!\RivetCore\Webhooks\UrlPolicy::connectedToVetted(curl_getinfo($ch, CURLINFO_PRIMARY_IP), $target)) {
            $info = [];   // CORE-DS-73: the handshake was not with a vetted address: nothing of it is shown
        }
        unset($ch);
        $leaf = $info[0] ?? null;
        $pem = is_array($leaf) && is_string($leaf['Cert'] ?? null) ? $leaf['Cert'] : null;
        $der = $pem === null ? false : base64_decode((string) preg_replace('/-----[A-Z ]+-----|\s+/', '', $pem), true);
        if ($der === false || $der === '') {
            return ['ok' => false, 'error' => self::UNREACHABLE];
        }
        $parsed = function_exists('openssl_x509_parse') ? @openssl_x509_parse($pem) : false;
        $out = ['ok' => true, 'pin' => hash('sha384', $der), 'sha256' => hash('sha256', $der)];
        $trusted = $this->verifiesWithSystemRoots($norm, $target);
        $out['publicly_trusted'] = $trusted;
        $out['note'] = $trusted
            ? 'This certificate is publicly trusted: no pin needed. Leave the pin empty so installs keep working when the certificate is renewed.'
            : 'This certificate is not trusted by the system certificate store (a private CA or a self-signed certificate). Compare the pin with the hash MeshCentral shows before saving it, and update it whenever the certificate is replaced.';
        if (is_array($parsed)) {
            $cn = $parsed['subject']['CN'] ?? null;
            $out['subject'] = is_string($cn) ? mb_substr($cn, 0, 200) : '';
            $out['not_after'] = isset($parsed['validTo_time_t']) ? gmdate('Y-m-d\TH:i:s\Z', (int) $parsed['validTo_time_t']) : '';
        }

        return $out;
    }

    /**
     * Does the server's certificate verify against the system trust store for its host name? One more handshake, verified this time, to the same pinned addresses.
     *
     * @param array{host:string,port:int,ips:list<string>} $target
     */
    private function verifiesWithSystemRoots(string $norm, array $target): bool
    {
        $ch = curl_init(\RivetCore\Webhooks\WebhookDispatcher::pinnedUrl(rtrim($norm, '/') . '/health.ashx', $target));
        if ($ch === false) {
            return false;
        }
        $opts = [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_NOBODY => true,
            CURLOPT_TIMEOUT => self::PROBE_TIMEOUT_S,
            CURLOPT_CONNECTTIMEOUT => self::PROBE_CONNECT_TIMEOUT_S,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_PROXY => '',
            CURLOPT_NOPROXY => '*',
        ];
        if ($target['ips'] !== [] && filter_var($target['host'], FILTER_VALIDATE_IP) === false) {
            $opts[CURLOPT_RESOLVE] = [$target['host'] . ':' . $target['port'] . ':' . implode(',', $target['ips'])];
        }
        curl_setopt_array($ch, $opts);
        curl_exec($ch);
        $errno = curl_errno($ch);
        $vetted = \RivetCore\Webhooks\UrlPolicy::connectedToVetted(curl_getinfo($ch, CURLINFO_PRIMARY_IP), $target);   // CORE-DS-73
        unset($ch);

        return $errno === 0 && $vetted;
    }
}
