<?php

declare(strict_types=1);

namespace RivetCore\Navigation;

/**
 * The fixed list of values of the Assets "Source" filter, so both editions offer the same one. Source is a query parameter of the
 * Assets page, not a navigation item; a source whose switch or gate is off is not offered.
 *
 * @api
 */
final class AssetSources
{
    /** @return list<array{id:string,label:string,switch:?string,gate:?string}> */
    public static function all(): array
    {
        return [
            ['id' => 'agent', 'label' => 'Agent-managed', 'switch' => null, 'gate' => null],
            ['id' => 'vendor', 'label' => 'Vendor RMM', 'switch' => null, 'gate' => 'vendor_rmm'],
            ['id' => 'mobile', 'label' => 'Mobile (MDM)', 'switch' => null, 'gate' => 'mdm'],
            ['id' => 'intune', 'label' => 'Intune', 'switch' => null, 'gate' => 'intune'],
            ['id' => 'hypervisor', 'label' => 'Hypervisor hosts', 'switch' => 'hypervisor', 'gate' => null],
            ['id' => 'unmanaged', 'label' => 'Unmanaged', 'switch' => null, 'gate' => null],
        ];
    }

    /** @return list<array{id:string,label:string}> the sources this viewer is offered */
    public static function offered(ManifestContext $ctx): array
    {
        $out = [];
        foreach (self::all() as $s) {
            if ($ctx->passes($s['switch'], null, $s['gate'])) {
                $out[] = ['id' => $s['id'], 'label' => $s['label']];
            }
        }

        return $out;
    }
}
