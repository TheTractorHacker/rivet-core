<?php

declare(strict_types=1);

namespace RivetCore\Audit;

use RivetCore\Contracts\RequestContextInterface;
use RivetCore\Database\DatabaseInterface;
use RivetCore\Database\TransactionGuard;
use RivetCore\Database\TransactionLostException;

/**
 * Append-only structured audit trail. Nothing here reads, updates or deletes
 * rows; edition pages that display the trail query audit_events themselves.
 *
 * Request facts (IP, user agent, request id) come from the injected
 * RequestContextInterface, never from superglobals.
 *
 * @api
 */
final class AuditService
{
    private const SUMMARY_MAX = 500;
    private const USER_AGENT_MAX = 255;
    // Column widths of audit_events, so an over-long value is clamped instead of throwing (strict SQL) or truncating silently.
    private const EVENT_TYPE_MAX = 100;
    private const ENTITY_TYPE_MAX = 100;
    private const ENTITY_ID_MAX = 64;
    private const ACTION_MAX = 50;
    private const REQUEST_ID_MAX = 64;
    private const IP_MAX = 64;
    /** Metadata keys whose values are never stored. */
    private const SECRET_KEY = '/^(password|passwd|pwd|secret|client_secret|token|access_token|refresh_token|id_token|api_key|apikey|authorization|private_key)$/i';
    /** Compared after lower-casing and dropping every non-alphanumeric character, so "X-Api-Key", "db_password" and "Client Secret" match. */
    private const SECRET_NAMES = ['pwd', 'authorization', 'bearer', 'cookie', 'setcookie', 'otp', 'totp', 'credential', 'credentials', 'xapikey'];
    private const SECRET_SUFFIXES = ['password', 'passwd', 'passphrase', 'secret', 'apikey', 'privatekey', 'token'];
    /** audit_events.metadata_json is a TEXT column (65535 bytes); a larger value makes the INSERT fail and the event would be lost. */
    private const METADATA_MAX_BYTES = 60000;

    /**
     * @param (\Closure(string,?int,?string,?string,string,?string,array<string,mixed>):void)|null $afterLog called after a row is recorded
     *        with (eventType, actorUserId, entityType, entityId, action, summary, metadata); lets an edition fan the event out to
     *        webhooks and automation rules. Whatever it does or throws, the audit write and the caller are unaffected. Inside a transaction that Core opened it is called
     *        after the commit (and not at all after a rollback).
     * @param AuditChainWriter|null $chain when given, every row is added to the tamper-evident hash chain (ERR-04, needs migration
     *        0048); without it rows are plain, exactly as before. If the chain cannot be extended the row is still stored, unchained; only an
     *        error that ended the caller's open transaction goes up, as {@see TransactionLostException}.
     */
    public function __construct(
        private DatabaseInterface $database,
        private RequestContextInterface $request,
        private ?\Closure $afterLog = null,
        private ?AuditChainWriter $chain = null,
    ) {
    }

    /**
     * @param mixed $entityId int|string|null; stored as a string
     * @param array<string,mixed> $metadata
     */
    public function log(
        string $eventType,
        ?int $actorUserId,
        ?string $entityType,
        mixed $entityId,
        string $action,
        ?string $summary = null,
        array $metadata = [],
    ): void {
        $userAgent = $this->request->userAgent();
        $entityIdStr = $entityId === null ? null : self::clamp((string) $entityId, self::ENTITY_ID_MAX);

        $sql = 'INSERT INTO audit_events
                (event_type, actor_user_id, entity_type, entity_id, action, summary, metadata_json, ip_address, user_agent, request_id)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)';
        $params = [
            self::clamp($eventType, self::EVENT_TYPE_MAX),
            $actorUserId,
            $entityType === null ? null : self::clamp($entityType, self::ENTITY_TYPE_MAX),
            $entityIdStr,
            self::clamp($action, self::ACTION_MAX),
            $summary === null ? null : mb_substr($summary, 0, self::SUMMARY_MAX),
            $metadata ? self::encodeMetadata($metadata) : null,
            self::clampNullable($this->request->ipAddress(), self::IP_MAX),
            $userAgent === null ? null : mb_substr($userAgent, 0, self::USER_AGENT_MAX),
            self::clampNullable($this->request->requestId(), self::REQUEST_ID_MAX),
        ];
        $open = TransactionGuard::maybeOpen($this->database);   // on the connection, whichever adapter object opened it
        if ($this->chain !== null) {
            try {
                $this->chain->appendIn($sql, $params, $open);
            } catch (\Throwable $e) {
                $this->rethrowIfLost($e, $open);
                // The event must not be lost because the chain could not be extended: store it unchained (the verifier reports it).
                error_log('rivetcore audit chain not extended (' . $e::class . ' ' . $e->getCode() . '); the event was stored unchained');
                $this->store($sql, $params, $open);
            }
        } else {
            $this->store($sql, $params, $open);
        }

        if ($this->afterLog !== null) {
            // the redacted copy: the fan-out leaves the database's trust boundary (webhooks, automation rules)
            $event = [$eventType, $actorUserId, $entityType, $entityId === null ? null : (string) $entityId, $action, $summary, self::redact($metadata)];
            if ($this->holds > 0) {
                $this->held[] = $event;
            } else {
                $this->fanOut($event, $open);
            }
        }
    }

    /** How many transactions of Core hold the fan-out back. */
    private int $holds = 0;
    /** @var list<array{string,?int,?string,?string,string,?string,mixed}> */
    private array $held = [];
    /** @var (\Closure(TransactionLostException):void)|null */
    private ?\Closure $onLost = null;

    /**
     * Core opened a transaction: the fan-out of events written from now on waits for {@see release()}, so an attempt that is rolled back (and perhaps repeated) announces
     * nothing and a committed one announces each event once.
     *
     * @internal
     * @param (\Closure(TransactionLostException):void)|null $onLost told when an audit write finds that the database ended the transaction
     */
    public function hold(?\Closure $onLost = null): void
    {
        ++$this->holds;
        $this->onLost ??= $onLost;
    }

    /** @internal The transaction of the matching {@see hold()} ended. */
    public function release(bool $committed): void
    {
        $this->holds = max(0, $this->holds - 1);
        if ($this->holds > 0) {
            return;
        }
        $held = $this->held;
        $this->held = [];
        $this->onLost = null;
        foreach ($committed ? $held : [] as $event) {
            $this->fanOut($event, false);
        }
    }

    /** @param array{string,?int,?string,?string,string,?string,mixed} $event */
    private function fanOut(array $event, bool $open): void
    {
        if ($this->afterLog === null) {
            return;
        }
        try {
            ($this->afterLog)(...$event);
        } catch (\Throwable $e) {
            $this->rethrowIfLost($e, $open);   // otherwise the fan-out is best effort
        }
    }

    /** @param list<mixed> $params */
    private function store(string $sql, array $params, bool $open): void
    {
        try {
            $this->database->execute($sql, $params);
        } catch (\Throwable $e) {
            $this->rethrowIfLost($e, $open);

            throw $e;
        }
    }

    /** An audit failure is tolerated, a transaction the database has ended is not: the caller would go on in autocommit and report success for work that is gone. */
    private function rethrowIfLost(\Throwable $e, bool $open): void
    {
        try {
            TransactionGuard::rethrowIfLost($e, $this->database, $open);
        } catch (TransactionLostException $lost) {
            if ($this->onLost !== null) {
                ($this->onLost)($lost);
            }

            throw $lost;
        }
    }

    private static function clamp(string $value, int $max): string
    {
        return mb_substr($value, 0, $max);
    }

    private static function clampNullable(?string $value, int $max): ?string
    {
        return $value === null ? null : mb_substr($value, 0, $max);
    }

    /** @param array<string,mixed> $metadata */
    private static function encodeMetadata(array $metadata): string
    {
        try {
            $json = json_encode(self::redact($metadata), JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
            if (strlen($json) > self::METADATA_MAX_BYTES) {
                // Never lose the event because its metadata is large (an oversized value would make the INSERT fail):
                // keep the small top-level values, replace the big ones, and as a last resort store only a marker.
                $shrunk = [];
                foreach (self::redact($metadata) as $k => $v) {
                    $enc = json_encode($v, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
                    $shrunk[$k] = $enc !== false && strlen($enc) <= 1000 ? $v : '[truncated: ' . ($enc === false ? 'unencodable' : strlen($enc) . ' bytes') . ']';
                }
                $shrunk['_truncated'] = true;
                $json = json_encode($shrunk, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
                if (strlen($json) > self::METADATA_MAX_BYTES) {
                    return json_encode(['_truncated' => true, '_original_bytes' => strlen($json)], JSON_THROW_ON_ERROR);
                }
            }

            return $json;
        } catch (\Throwable) {
            return '{"_error":"metadata could not be encoded"}';
        }
    }

    private static function redact(mixed $value, int $depth = 0): mixed
    {
        if (is_array($value) && $depth > 8) {
            return '[truncated]'; // deeper than we inspect: never store what we did not check for secrets
        }
        if (!is_array($value)) {
            return is_resource($value) ? '[unserializable]' : $value;
        }
        $out = [];
        foreach ($value as $k => $v) {
            $out[$k] = is_string($k) && self::isSecretKey($k) ? '[redacted]' : self::redact($v, $depth + 1);
        }

        return $out;
    }

    private static function isSecretKey(string $key): bool
    {
        if (preg_match(self::SECRET_KEY, $key) === 1) {
            return true;
        }
        $n = preg_replace('/[^a-z0-9]/', '', strtolower($key)) ?? '';
        if (in_array($n, self::SECRET_NAMES, true)) {
            return true;
        }
        foreach (self::SECRET_SUFFIXES as $suffix) {
            if (str_ends_with($n, $suffix)) {
                return true;
            }
        }

        return false;
    }
}
