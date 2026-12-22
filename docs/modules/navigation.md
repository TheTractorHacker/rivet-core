# Navigation manifest

`RivetCore\Navigation` holds the one navigation structure RivetIT and RivetMSP share: seven fixed hubs (Dashboard, Alerts, Infrastructure, Endpoint management, Security, Administration, CRM), their entries, tabs and the device-page tabs. It is data only: no HTML, no URLs. An edition maps entry ids and page ids to its own files and keeps every permission check; the manifest says what to draw and when.

## Use

<!-- skip: illustrative, needs an edition context -->
```php
$ctx = new ManifestContext('msp', $enabledSwitches, fn ($a) => $user->can($a), fn ($g) => $gates[$g] ?? false, reservedLabels: ['Clients', 'Tickets'], deviceFacts: ['hypervisor_host' => true]);
$tree = Navigation::visible($ctx);          // hubs with at least one visible entry
$tabs = Navigation::deviceTabs($ctx, 'agent');
$old  = Navigation::redirects();            // old page id => [entry id, tab id|null]
$dups = Navigation::labelClashes($ctx);     // must be []
```

## Rules

- A hub with nothing visible is absent. An entry with tabs is visible only when at least one tab is; it links to its first visible tab. A hub with exactly one visible entry is a plain link and may share that entry's label.
- A disabled switch, a missing ability or a failed gate removes the entry or tab; nothing is drawn empty or greyed out.
- Security (`security_config`, `security_providers`, `wazuh`, `clamav`) and Configuration management (`config_management`, Administration, `config.edit`) belong to the planned security module and stay hidden until an edition turns those switches on. See `docs/design/security-config/DESIGN.md`.
- Assets Active/Trash is one entry with two tabs (Trash behind gate `assets.level3`). Source lists (`AssetSources`) are a filter, not nav items.
- Editions add their own sections outside the manifest and list those labels as `reservedLabels`.

## Abilities an edition must answer

The ability callable is asked for short names. A name it does not know must be answered `false`, so an edition maps every one of these before it takes a new Core: `alert.manage`, `audit.read`, `patch.view` (patch compliance, approvals, policies), `software.view` (software catalog, assignments, report), `job.run_saved` (Logs), and the security module's `config.edit`, `config.approve`, `config.deploy`, `security.view`.

## Old alert pages

`rmm_alerts`, the older list of every alert source, redirects to the Alerts entry's `open` tab, which each edition maps to its own all-sources list. `rmm_agent_alerts`, the endpoint agent's alerts, redirects to `agent_alerts`.

## Checking an edition

Edition tests extend `RivetCore\Testing\NavigationConformanceTestCase`. An edition without PHPUnit calls the same checks directly:

<!-- skip: illustrative, needs an edition context -->
```php
$failures = \RivetCore\Testing\NavigationChecks::run($fullContext, fn (string $entryId): ?string => $urls[$entryId] ?? null);
```

`$fullContext` has every switch on, every ability and gate true, and the edition's own labels as reserved labels. An empty list is a pass.
