<?php

declare(strict_types=1);

namespace RivetCore\Security;

/**
 * The questions a security tool answers (Wazuh, ClamAV, later others). Core decides who may do anything, audits it and records the result; a
 * provider never decides authorization and never receives a secret it was not given for the call. A provider must not throw for an ordinary
 * "no" (unreachable, not installed): it answers with a health or null.
 *
 * @api
 */
interface SecurityProvider
{
    /** A lower-case token (`^[a-z][a-z0-9_]{0,31}$`), stable for ever: it is stored in rows and used as a switch name. */
    public function id(): string;

    /** Human name for the UI. */
    public function label(): string;

    /** Is the tool installed on the device, and in what state? Null when the provider has no knowledge of the device. */
    public function discover(int $clientId, int $deviceId): ?SecurityDeviceState;

    /** The installed version on a device, or the version of the client's integration (manager) when $deviceId is null. Null when unknown. */
    public function version(int $clientId, ?int $deviceId = null): ?string;

    /** Health of the client's integration (or of one device when $deviceId is given). */
    public function health(int $clientId, ?int $deviceId = null): ProviderHealth;

    /**
     * Describes the configuration the provider accepts: a map of field name to ['type' => string|int|bool|enum|list, 'required' => bool, 'secret' => bool, 'label' => string, ...].
     * A `secret` field is sealed by the integration store and never returned.
     *
     * @return array<string,array<string,mixed>>
     */
    public function configSchema(): array;

    /**
     * Checks a configuration; returns the problems (empty list: valid).
     *
     * @param array<string,mixed> $config
     * @return list<string>
     */
    public function validate(array $config): array;

    /**
     * A read-only preview of what would be written for an operating system (`windows`, `linux`, `macos`). Never touches a device.
     *
     * @param array<string,mixed> $config
     */
    public function render(array $config, string $os): string;

    /**
     * The steps that would apply a published revision to a device.
     *
     * @param array<string,mixed> $config
     * @return list<DeployStep>
     */
    public function deployPlan(string $revisionHash, array $config, int $deviceId): array;

    /**
     * The on-demand actions the provider offers, as action id => label (for example `scan`, `update_signatures`). Core checks the ability before it runs one.
     *
     * @return array<string,string>
     */
    public function actions(): array;

    /**
     * Findings the provider has seen for a client since a time (best effort, newest last).
     *
     * @return list<SecurityFinding>
     */
    public function events(int $clientId, \DateTimeImmutable $since): array;

    public function upgradeInfo(): UpgradeInfo;
}
