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

Edition tests extend `RivetCore\Testing\NavigationConformanceTestCase`.
