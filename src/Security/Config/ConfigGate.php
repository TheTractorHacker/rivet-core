<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

use RivetCore\Rmm\Settings\RmmSettings;

/**
 * The `config_management` switch. The default gate is closed: a service built without one refuses to do anything, so nothing changes until an edition
 * opens it from its settings ({@see fromSettings()}); `RmmSettings::featureOn()` already reports the sub-switch off while `security_config` is off.
 *
 * @api
 */
final class ConfigGate
{
    /** @param \Closure():bool $on */
    private function __construct(private readonly \Closure $on)
    {
    }

    public static function fromSettings(RmmSettings $settings): self
    {
        return new self(static fn (): bool => $settings->featureOn('config_management'));
    }

    /** @param \Closure():bool $on */
    public static function fromClosure(\Closure $on): self
    {
        return new self($on);
    }

    public static function closed(): self
    {
        return new self(static fn (): bool => false);
    }

    public static function open(): self
    {
        return new self(static fn (): bool => true);
    }

    public function isOn(): bool
    {
        return ($this->on)();
    }

    /** @throws ConfigDisabled */
    public function require(): void
    {
        if (!$this->isOn()) {
            throw new ConfigDisabled();
        }
    }
}
