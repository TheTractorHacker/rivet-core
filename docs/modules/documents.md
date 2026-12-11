# Documents

Namespace `RivetCore\Documents` (kits in `RivetCore\Testing`). Phase 1 of the service-delivery programme: a merge engine, a
template store with immutable versions, and the contract an edition implements to supply data. There is no UI, nothing is
seeded, and nothing happens until an edition calls it. Decisions: [ADR index](../design/documents/README.md).

## Overview

Owns two tables (migration `0059_document_templates`): `doc_templates` (one row per template identity: key, client scope,
type, title) and `doc_template_versions` (one row per version: state `draft`/`published`/`archived`, source
`builtin`/`custom`, body, metadata, SHA-256 content hash, `based_on_version_id`, author, timestamps). `client_id` 0 means the
whole organisation; no foreign keys, like every Core table.

- `Merge`: pure, logic-less renderer. Grammar derived from `Webhooks\PayloadTemplate` (which is untouched).
- `MergeOptions`: escaping, partials, missing-value marker and every limit.
- `MergeContextProviderInterface`: what an edition supplies (client, site, asset, project, quote data).
- `DocumentTemplateStoreInterface`, `DbDocumentTemplateStore`: templates and versions with the life cycle below.
- `TemplateRenderer`: renders the PUBLISHED version of a stored template, with stored templates as reusable sections.
- `DocumentContentHash`: the fingerprint of a version (body plus canonical metadata).

## Grammar

| Syntax | Meaning |
|---|---|
| `{{client.name}}` | value at a dotted path; list items by number (`lines.0.name`) |
| `{{x\|default:"-"}}` `upper` `lower` `trim` `truncate:80` | filters, chained left to right |
| `{{x\|number:2}}` | `1234.5` becomes `1,234.50` |
| `{{x\|date:"Y-m-d"}}` | ISO 8601 input only, output in UTC; anything else (including "now") is left as written |
| `{{#if x}}..{{else}}..{{/if}}` | present = not null, not "", not [], not false (0 is present) |
| `{{#if x == "a"}}` `{{#if x != "a"}}` | equality with a quoted string, compared as text |
| `{{#unless x}}..{{/unless}}` | the opposite of `#if` |
| `{{#each list}}..{{this.name}} {{@number}}..{{/each}}` | repeat; `{{this}}` for plain items, `@index` from 0, `@number` from 1 |
| `{{> key}}` | reusable section (partial) |
| `{{! note }}` | comment, dropped |

Values are HTML-escaped by default; template text is the author's own. There is deliberately no raw filter. A literal `{{`
cannot appear in a template. Missing values render as nothing (or `MergeOptions::$missingMarker`) and are listed in
`MergeResult::$missing`; a `|default` counts as found; `#if` on an absent path is not reported (it is how optional sections
work). Limits (all in `MergeOptions`): template 256 KB, output 2 MB, 2000 tags, 50,000 steps, partial depth 5, block depth 10,
500 iterations per list. Breaking one throws `MergeException`.

<!-- run -->
```php
use RivetCore\Documents\Merge;
use RivetCore\Documents\MergeOptions;

$template = '<h1>{{client.name}}</h1>{{#each lines}}<li>{{this.name}}: {{this.price|number:2}}</li>{{/each}}{{> footer}}{{client.fax}}';
$result = Merge::render(
    $template,
    ['client' => ['name' => 'Acme <&> Ltd'], 'lines' => [['name' => 'Switch', 'price' => 1200]]],
    new MergeOptions(partials: ['footer' => '<p>Prepared for {{client.name}}</p>']),
);
echo $result->output, "\n";
echo 'missing: ', implode(', ', $result->missing), "\n";
if (!str_contains($result->output, 'Acme &lt;&amp;&gt; Ltd') || $result->missing !== ['client.fax']) {
    exit(1);
}
```

## Contracts an edition must implement

`MergeContextProviderInterface`: `scopes()` and `context(array $refs, ?int $actorUserId): ?array`. Plain data only, no secrets
(a document carries a reference, never a credential value), only listed scopes, `null` for a missing record AND for one the
actor may not see, deterministic. Check it with `Testing\MergeContextProviderConformanceTestCase`; `InMemoryMergeContextProvider`
is the fake. Core never reads edition tables.

## Version life cycle

`draft` -> `published` -> `archived`. Only a draft is editable; a published or archived version's body, metadata and hash never
change (`VersionStateException`; enforced by a `WHERE state = 'draft'` guard on the one statement that writes content, and
tested). At most one draft and one published version per template; publishing archives the previous one. Version numbers are
never reused. Publishing and archiving write audit rows `document.template_published` / `document.template_archived` in the
same transaction (no audit row, no change); metadata holds ids, key, version numbers and the hash, never the body. Both events
are in `Webhooks\EventCatalog`. Check a store with `Testing\DocumentTemplateStoreConformanceTestCase`; `InMemoryDocumentTemplateStore` is the fake.

## Configuration

None. Off by default: with no template stored nothing changes. An edition adds its own module toggle in front of its pages.

## How it fails

Bad input throws `InvalidArgumentException` (`MergeException` for template problems); illegal life-cycle moves throw
`VersionStateException` and change nothing. `verify()` returns false for a version whose stored hash no longer matches.

## Security notes

No code execution, no filesystem or network access from a template, objects and closures in a context are unreachable, merged
values are escaped on insertion. Drafts and archived versions are never rendered by `TemplateRenderer`. Credentials never
belong in templates or context (ADR-010).

## Used by (RivetIT and RivetMSP)

Nothing yet. Next: the seeder and three-way adopt (phase 2), sign-off records (phase 3), the MSP context provider and SOW page.

## Links

[ADRs](../design/documents/README.md) | [Webhooks](webhooks.md) | [Migration](migration.md)
