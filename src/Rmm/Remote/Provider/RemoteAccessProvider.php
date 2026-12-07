<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Remote\Provider;

/**
 * One way of giving a technician remote access to a device (today MeshCentral; see docs/rmm/REMOTE_PROVIDERS.md). Core keeps everything that is not provider-specific:
 * the abilities, the switches, the client scope, the client session policy, the single-use redeem code, the rate limits and the audit rows. A provider only answers the
 * seven questions below, and it never decides WHETHER a technician may connect: every method here runs after Core's own gate.
 *
 * Contract for every implementation (the abstract conformance test {@see \RivetCore\Tests\Support\RemoteAccessProviderConformanceCase} checks it):
 *  - `id()` is a stable lower-case token (`^[a-z][a-z0-9_]{0,31}$`), the value stored in the per-client setting and sent as `provider` in the redeem answer.
 *  - Methods never throw for an expected refusal; they return the documented `ok:false` shape. An unexpected failure may throw, and the caller fails closed.
 *  - No method writes a secret into its result except `launch()`'s `url` and `redeem()`'s `block`, which are the grant itself and are never stored by Core.
 *
 * @api
 */
interface RemoteAccessProvider
{
    /** The provider's id, for example `mesh`. */
    public function id(): string;

    /**
     * Build the technician's launch for one device. The caller has already authorised the technician for this device.
     *
     * @param array<string,mixed> $dev the device row
     * @param string $view desktop, terminal or files
     * @return array{ok:bool,code:string,message:string,url?:string,session_id?:string}
     */
    public function launch(array $dev, string $username, int $userId, bool $force = false, string $view = 'desktop'): array;

    /**
     * The provider block for a redeemed Rivet Console code: what the console needs to open the session. Core's own record decides every value, never the caller.
     * `technician` is the provider-side account name; `block` is returned to the console under the provider's id (`mesh` for Mesh).
     *
     * @return array{ok:true,technician:string,block:array<string,mixed>}|array{ok:false,code:string}
     */
    public function redeem(int $userId, string $userName, bool $once): array;

    /**
     * What this provider can open on one device.
     *
     * @param array<string,mixed> $dev the device row
     * @return array{desktop:bool,terminal:bool,files:bool,audio:bool,privacy:bool}
     */
    public function capabilities(array $dev): array;

    /**
     * Whether a session could be started on this device now, ignoring whether the device is online: `ready` plus a stable `code` (`ok` when ready) and a human message.
     *
     * @param array<string,mixed> $dev the device row
     * @return array{ready:bool,code:string,message:string}
     */
    public function ready(array $dev): array;

    /**
     * Whether the provider's own agent or component can be installed on this device and why not. It does not queue anything in P1 (the Mesh install job stays in
     * {@see \RivetCore\Rmm\Remote\RemoteActions}).
     *
     * @param array<string,mixed> $dev the device row
     * @return array{ok:bool,code:string,message:string}
     */
    public function install(array $dev): array;

    /**
     * End a session from Core. A provider that cannot (Mesh: the relay logs are authoritative) answers `ok:false` with code `unsupported`.
     *
     * @return array{ok:bool,code:string,message:string}
     */
    public function end(string $sessionId): array;

    /**
     * What the provider can say about one session after the fact, labelled with where it comes from.
     *
     * @return array{provider:string,session_id:string,source:string,provenance:string,events:list<array<string,mixed>>}
     */
    public function evidence(string $sessionId): array;
}
