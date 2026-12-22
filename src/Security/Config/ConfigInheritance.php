<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

/**
 * Effective configuration of one device from the published revisions that reach it, and an explanation of where each value came from. Pure: no database.
 *
 * The layers are those of {@see ConfigLayer} (the order of `Rmm\Policy\PolicyResolver` with the operating system added); the most specific layer wins, and inside one
 * layer the newer revision (higher id) wins, so the answer never depends on the order of the input. For `json` profiles the merge is per key (objects merge
 * recursively, a list or scalar is replaced as a whole) and `sources` names the layer that supplied each dotted key. For `xml`, `yaml` and `native` Core cannot
 * merge safely, so the most specific revision wins as a whole (`sources` has the single key `*`); revisions of another format than the winner's are ignored and reported in `ignored`.
 *
 * The result is a preview and an explanation. Deployment still moves one approved revision at a time; the `hash` of the result is what an agent that merges the same
 * revisions would report.
 *
 * @api
 */
final class ConfigInheritance
{
    /**
     * @param list<ConfigRevision> $revisions newest revision of each profile of one provider (the caller picks them)
     * @param array{device_id:int,site_id?:int,group_ids?:list<int>,os?:string} $device
     * @return array{provider:string,format:string,body:string,hash:string,sources:array<string,array<string,mixed>>,overridden:array<string,list<array<string,mixed>>>,layers:list<array<string,mixed>>,ignored:list<array<string,mixed>>}|null null when nothing reaches the device
     */
    public static function resolve(array $revisions, array $device): ?array
    {
        $applicable = array_values(array_filter($revisions, static fn (ConfigRevision $r): bool => self::reaches($r, $device)));
        if ($applicable === []) {
            return null;
        }
        $providers = array_unique(array_map(static fn (ConfigRevision $r): string => $r->provider, $applicable));
        if (count($providers) !== 1) {
            throw new \InvalidArgumentException('Resolve one provider at a time.');
        }
        // least specific first; the same layer: older first, so the newer overlays it
        usort($applicable, static fn (ConfigRevision $a, ConfigRevision $b): int => [ConfigLayer::ORDER[$a->layer], $a->id] <=> [ConfigLayer::ORDER[$b->layer], $b->id]);
        $top = $applicable[count($applicable) - 1];
        $use = array_values(array_filter($applicable, static fn (ConfigRevision $r): bool => $r->format === $top->format));
        $ignored = array_map(static fn (ConfigRevision $r): array => self::src($r), array_values(array_filter($applicable, static fn (ConfigRevision $r): bool => $r->format !== $top->format)));
        $schema = max(array_map(static fn (ConfigRevision $r): int => $r->schemaVersion, $use));

        if ($top->format !== ConfigFormat::Json) {
            $body = $top->body;
            $overridden = ['*' => array_map(static fn (ConfigRevision $r): array => self::src($r), array_slice($use, 0, -1))];

            return ['provider' => $top->provider, 'format' => $top->format->value, 'body' => $body, 'hash' => ConfigRevision::hashOf($top->provider, $schema, $top->format, $body),
                'sources' => ['*' => self::src($top)], 'overridden' => array_filter($overridden), 'layers' => array_map(static fn (ConfigRevision $r): array => self::src($r), $use), 'ignored' => $ignored];
        }

        $merged = [];
        $sources = [];
        $overridden = [];
        foreach ($use as $r) {
            $d = json_decode($r->body, true);
            if (!is_array($d)) {
                throw new \InvalidArgumentException('Revision ' . $r->id . ' is not a JSON object.');
            }
            self::overlay($merged, $d, '', self::src($r), $sources, $overridden);
        }
        self::sortKeys($merged);
        ksort($sources, SORT_STRING);
        ksort($overridden, SORT_STRING);
        $body = json_encode($merged === [] ? new \stdClass() : $merged, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        return ['provider' => $top->provider, 'format' => 'json', 'body' => $body, 'hash' => ConfigRevision::hashOf($top->provider, $schema, ConfigFormat::Json, $body),
            'sources' => $sources, 'overridden' => $overridden, 'layers' => array_map(static fn (ConfigRevision $r): array => self::src($r), $use), 'ignored' => $ignored];
    }

    /**
     * Whether a revision's layer reaches a device: `client` every device, `site` the device's site, `group` a group it is in, `os` its operating system,
     * `device` that device. A device the facts of which are missing is not reached by a layer that needs them.
     *
     * @param array{device_id:int,site_id?:int,group_ids?:list<int>,os?:string} $d
     */
    public static function reaches(ConfigRevision $r, array $d): bool
    {
        return match ($r->layer) {
            ConfigLayer::COMPANY, ConfigLayer::CLIENT => true,
            ConfigLayer::SITE => isset($d['site_id']) && (string) $d['site_id'] === $r->layerRef,
            ConfigLayer::GROUP => in_array((int) $r->layerRef, array_map('intval', $d['group_ids'] ?? []), true),
            ConfigLayer::OS => isset($d['os']) && $d['os'] === $r->layerRef,
            ConfigLayer::DEVICE => (string) $d['device_id'] === $r->layerRef,
            default => false,
        };
    }

    /** @return array<string,mixed> */
    private static function src(ConfigRevision $r): array
    {
        return ['layer' => $r->layer, 'layer_ref' => $r->layerRef, 'profile_id' => $r->profileId, 'revision_id' => $r->id, 'revision' => $r->number, 'hash' => $r->contentHash];
    }

    /**
     * @param array<string,mixed> $into
     * @param array<string,mixed> $from
     * @param array<string,mixed> $src
     * @param array<string,array<string,mixed>> $sources
     * @param array<string,list<array<string,mixed>>> $overridden
     */
    private static function overlay(array &$into, array $from, string $prefix, array $src, array &$sources, array &$overridden): void
    {
        foreach ($from as $k => $v) {
            $key = $prefix === '' ? (string) $k : $prefix . '.' . $k;
            if (is_array($v) && !array_is_list($v) && isset($into[$k]) && is_array($into[$k]) && !array_is_list($into[$k])) {
                self::overlay($into[$k], $v, $key, $src, $sources, $overridden);
                continue;
            }
            if (isset($sources[$key])) {
                $overridden[$key][] = $sources[$key];
            }
            // replacing a whole object also replaces what the lower layers said about the keys inside it
            if (is_array($v) && !array_is_list($v)) {
                foreach (array_keys($sources) as $sk) {
                    if (str_starts_with($sk, $key . '.')) {
                        $overridden[$sk][] = $sources[$sk];
                        unset($sources[$sk]);
                    }
                }
                self::mark($v, $key, $src, $sources);
            }
            $into[$k] = $v;
            $sources[$key] = $src;
        }
    }

    /**
     * @param array<string,mixed> $v
     * @param array<string,mixed> $src
     * @param array<string,array<string,mixed>> $sources
     */
    private static function mark(array $v, string $prefix, array $src, array &$sources): void
    {
        foreach ($v as $k => $x) {
            $key = $prefix . '.' . $k;
            if (is_array($x) && !array_is_list($x)) {
                self::mark($x, $key, $src, $sources);
            } else {
                $sources[$key] = $src;
            }
        }
    }

    /** @param array<mixed> $a */
    private static function sortKeys(array &$a): void
    {
        if (!array_is_list($a)) {
            ksort($a, SORT_STRING);
        }
        foreach ($a as &$v) {
            if (is_array($v)) {
                self::sortKeys($v);
            }
        }
    }
}
