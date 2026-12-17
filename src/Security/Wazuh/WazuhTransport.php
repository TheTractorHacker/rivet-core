<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/**
 * The HTTP seam of the Wazuh provider. {@see CurlWazuhTransport} is the real one (TLS verified, SSRF-guarded, connection pinned); tests use
 * {@see \RivetCore\Testing\FakeWazuhServer}. An implementation must verify TLS (optionally against `$request->caPem`), never follow redirects,
 * and throw {@see WazuhException} for anything that is not an HTTP answer.
 *
 * @api
 */
interface WazuhTransport
{
    /** @throws WazuhException */
    public function send(WazuhRequest $request): WazuhResponse;
}
