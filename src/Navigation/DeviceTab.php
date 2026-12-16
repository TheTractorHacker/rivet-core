<?php

declare(strict_types=1);

namespace RivetCore\Navigation;

/**
 * One tab of the device page. `appliesTo` is the kind of device it applies to: `any`, `agent`, `vendor`, `mobile`, or `hypervisor_host`
 * (shown only when the context's device facts say the device reports as a host). `group` names the tab it is grouped under, `pill` the
 * label of the sub-view inside it.
 *
 * @api
 */
final readonly class DeviceTab
{
    public function __construct(
        public string $id,
        public string $label,
        public int $order,
        public string $group = '',
        public ?string $pill = null,
        public string $appliesTo = 'any',
        public ?string $switch = null,
        public ?string $ability = null,
        public ?string $gate = null,
    ) {
    }
}
