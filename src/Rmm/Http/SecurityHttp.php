<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Http;

use RivetCore\Contracts\AccessDenied;
use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmAuthorizer;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Security\Config\ConfigDisabled;
use RivetCore\Security\SecurityIntegrationException;
use RivetCore\Security\Wazuh\WazuhException;

/**
 * What the Security management routes share ({@see SecurityIntegrationApi}, {@see SecurityConfigApi}): the fixed order of checks, the JSON helpers and the mapping of
 * a refused request to a status. The order is always: switch (404 `disabled`), the technician's `rmm.device.view` (403), the client (422 when missing, 404 when
 * outside the caller's clients, the same answer as a client that does not exist), then the Security ability on that client (403 `forbidden`).
 *
 * @api
 */
final class SecurityHttp
{
    public const MAX_BODY = 2097152;

    public function __construct(
        private readonly RmmAuthorizer $authz,
        private readonly RmmSettings $settings,
        private readonly AccessPolicyInterface $policy,
    ) {
    }

    /**
     * Runs the common checks of a client-scoped route. Returns the response that refuses the request, or null with the client id and the JSON body.
     *
     * @param list<string> $features every one must be on (a sub-switch already reports off while its parent is off)
     * @param string|null $ability the Security ability the caller needs on the client (null: none beyond the device view)
     * @return array{0:?RmmResponse,1:int,2:array<string,mixed>}
     */
    public function enter(RmmRequest $req, RmmPrincipal $who, array $features, ?string $ability, ?int $client = null, bool $withBody = false): array
    {
        $gate = $this->gate($who, $features);
        if ($gate !== null) {
            return [$gate, 0, []];
        }
        $body = [];
        if ($withBody) {
            [$body, $bad] = self::body($req);
            if ($bad !== null) {
                return [$bad, 0, []];
            }
        }
        if ($client === null) {
            $raw = $body['client_id'] ?? $req->query['client_id'] ?? null;
            if (is_string($raw) && ctype_digit($raw)) {
                $raw = (int) $raw;
            }
            if (!is_int($raw) || $raw <= 0) {
                return [self::json(422, ['error' => 'client_id is required.', 'code' => 'invalid']), 0, []];
            }
            $client = $raw;
        }

        return [$this->scope($who, $client, $ability), $client, $body];
    }

    /**
     * The switch and device-view checks, before anything about the request is read.
     *
     * @param list<string> $features
     */
    public function gate(RmmPrincipal $who, array $features): ?RmmResponse
    {
        foreach ($features as $f) {
            if (!$this->settings->featureOn($f)) {
                return self::json(404, ['error' => 'This Security feature is not enabled.', 'code' => 'disabled']);
            }
        }
        if (($denied = $this->authz->check($who->userId, RmmAbility::DEVICE_VIEW, 0)) !== null) {
            return self::json(403, ['error' => $denied, 'code' => 'forbidden']);
        }

        return null;
    }

    /** The client scope (404) then the ability on the client (403). */
    public function scope(RmmPrincipal $who, int $client, ?string $ability): ?RmmResponse
    {
        if ($client <= 0 || !$this->authz->clientOk($who->userId, $client) || $this->authz->check($who->userId, RmmAbility::DEVICE_VIEW, $client) !== null) {
            return self::notFound();
        }
        if ($ability !== null && !$this->can($who->userId, $ability, $client)) {
            return self::json(403, ['error' => 'Your role cannot do that.', 'code' => 'forbidden']);
        }

        return null;
    }

    /** @return list<int>|null the clients the caller may see at all; null = every client */
    public function visibleClients(RmmPrincipal $who): ?array
    {
        return $this->authz->visibleClientIds($who->userId);
    }

    public function can(int $userId, string $ability, int $client): bool
    {
        try {
            return $this->policy->can($userId, $ability, 'client', $client);
        } catch (\Throwable) {
            return false;   // a policy that cannot answer denies
        }
    }

    /** Runs a service call and turns its refusals into responses; any other failure is left to the caller's 500. @param \Closure():RmmResponse $do */
    public static function guard(\Closure $do): RmmResponse
    {
        try {
            return $do();
        } catch (AccessDenied) {
            return self::json(403, ['error' => 'Your role cannot do that.', 'code' => 'forbidden']);
        } catch (SecurityIntegrationException $e) {
            return self::json($e->reason === SecurityIntegrationException::ADMIN_REQUIRED ? 403 : ($e->reason === SecurityIntegrationException::CONFLICT ? 409 : 422), ['error' => $e->getMessage(), 'code' => $e->reason]);
        } catch (ConfigDisabled) {
            return self::json(404, ['error' => 'This Security feature is not enabled.', 'code' => 'disabled']);
        } catch (WazuhException $e) {
            if ($e->getCode() === WazuhException::BUSY) {
                return self::json(429, ['error' => $e->getMessage(), 'code' => 'busy']);
            }
            if ($e->getCode() === WazuhException::TIMEOUT) {
                return self::json(504, ['error' => $e->getMessage(), 'code' => 'timeout']);
            }

            return self::json(502, ['error' => $e->getMessage(), 'code' => 'upstream']);
        } catch (\InvalidArgumentException | \LogicException $e) {
            if (str_starts_with($e->getMessage(), 'No such ')) {
                return self::notFound();   // an id of another client reads exactly like one that does not exist
            }
            if (!($e instanceof \InvalidArgumentException)) {
                return self::json(409, ['error' => $e->getMessage(), 'code' => 'conflict']);
            }

            return self::json(422, ['error' => $e->getMessage(), 'code' => 'invalid']);
        }
    }

    /** @return array{0:array<string,mixed>,1:?RmmResponse} */
    public static function body(RmmRequest $req): array
    {
        if ($req->declaredLength !== null && $req->declaredLength > self::MAX_BODY) {
            return [[], self::json(413, ['error' => 'Request body too large.', 'code' => 'too_large'])];
        }
        $raw = $req->bodyStream === null ? '' : stream_get_contents($req->bodyStream, self::MAX_BODY + 1);
        if ($raw === false || strlen($raw) > self::MAX_BODY) {
            return [[], self::json(413, ['error' => 'Request body too large.', 'code' => 'too_large'])];
        }
        if ($raw === '') {
            return [[], null];
        }
        $body = json_decode($raw, true);
        if (!is_array($body) || ($body !== [] && array_is_list($body))) {
            return [[], self::json(400, ['error' => 'Request body must be a JSON object.', 'code' => 'invalid'])];
        }

        /** @var array<string,mixed> $body */
        return [$body, null];
    }

    /**
     * Parses limit (1 to 200, default 50) and offset (0 to 1000000, default 0); null when one is present and not an integer in range.
     *
     * @return list<int>|null [limit, offset]
     */
    public static function paging(RmmRequest $req): ?array
    {
        $out = [];
        foreach (['limit' => [50, 1, 200], 'offset' => [0, 0, 1000000]] as $k => [$default, $min, $max]) {
            $raw = $req->query[$k] ?? '';
            if ($raw === '') {
                $out[] = $default;
                continue;
            }
            if (preg_match('/^[0-9]{1,7}$/D', $raw) !== 1 || (int) $raw < $min || (int) $raw > $max) {
                return null;
            }
            $out[] = (int) $raw;
        }

        return $out;
    }

    public static function notFound(): RmmResponse
    {
        return self::json(404, ['error' => 'Not found', 'code' => 'not_found']);
    }

    public static function methodNotAllowed(): RmmResponse
    {
        return self::json(405, ['error' => 'Method not allowed', 'code' => 'method_not_allowed']);
    }

    /** A positive integer from a path segment, or null. */
    public static function id(?string $seg): ?int
    {
        return $seg !== null && preg_match('/^[1-9][0-9]{0,17}$/D', $seg) === 1 ? (int) $seg : null;
    }

    /** @param array<mixed> $data */
    public static function json(int $status, array $data): RmmResponse
    {
        return new RmmResponse($status, ['Content-Type' => 'application/json'], (string) json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE | JSON_PRESERVE_ZERO_FRACTION));
    }

    public static function time(?\DateTimeInterface $t): ?string
    {
        return $t === null ? null : \DateTimeImmutable::createFromInterface($t)->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d\TH:i:s\Z');
    }
}
