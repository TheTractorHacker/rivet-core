<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln;

use RivetCore\Rmm\Support\Sql;

/**
 * Maps a Windows application to the `vendor:product` name CPE-based advisories use. The shipped table (`Data/windows-cpe-aliases.json`) is reviewed in pull requests;
 * an administrator's local rows (`rmm_vuln_alias`) are tried first, so a local alias wins. A name that no alias matches is simply not covered.
 *
 * @internal
 */
final class AliasTable
{
    /** @var list<array{id:string,name:string,publisher:string,package:string}>|null */
    private ?array $rules = null;

    public function __construct(private readonly Sql $sql, private readonly ?string $file = null)
    {
    }

    /** @return string|null the `vendor:product` package name, or null when no alias matches */
    public function match(string $name, string $publisher): ?string
    {
        foreach ($this->rules() as $r) {
            if (self::matches($r['name'], $name) && ($r['publisher'] === '' || self::matches($r['publisher'], $publisher))) {
                return $r['package'];
            }
        }

        return null;
    }

    /** A pattern from the data file or an administrator; an invalid pattern never matches (and never throws). */
    public static function matches(string $pattern, string $subject): bool
    {
        return $pattern !== '' && strlen($pattern) <= 200 && @preg_match('~' . str_replace('~', '\~', $pattern) . '~i', $subject) === 1;
    }

    /** @return list<array{id:string,name:string,publisher:string,package:string}> */
    private function rules(): array
    {
        if ($this->rules !== null) {
            return $this->rules;
        }
        $rules = [];
        try {
            foreach ($this->sql->all('SELECT alias_id, name_pattern, publisher_pattern, package FROM rmm_vuln_alias ORDER BY alias_id') as $r) {
                $rules[] = ['id' => (string) $r['alias_id'], 'name' => (string) $r['name_pattern'], 'publisher' => (string) $r['publisher_pattern'], 'package' => (string) $r['package']];
            }
        } catch (\Throwable) {
            // migration 0064 not applied: only the shipped aliases
        }
        $raw = @file_get_contents($this->file ?? __DIR__ . '/Data/windows-cpe-aliases.json');
        $d = is_string($raw) ? json_decode($raw, true) : null;
        foreach (is_array($d['aliases'] ?? null) ? $d['aliases'] : [] as $a) {
            if (is_array($a) && is_string($a['id'] ?? null) && is_string($a['name'] ?? null) && is_string($a['package'] ?? null)) {
                $rules[] = ['id' => $a['id'], 'name' => $a['name'], 'publisher' => is_string($a['publisher'] ?? null) ? $a['publisher'] : '', 'package' => $a['package']];
            }
        }

        return $this->rules = $rules;
    }
}
