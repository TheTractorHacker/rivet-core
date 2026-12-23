# RMM application vulnerability scanning (Core engine, slice 1)

Tells a technician which installed packages and applications have a known vulnerability, how severe it is, whether it is being actively exploited and which version fixes it. This is the **engine** only: tables, feed cache, matcher, findings, mute rules, nightly step, a read model, actions and read-only REST routes. There is no screen in Core; an edition builds one (see [What an edition adds](#what-an-edition-adds)). Design: `docs/superpowers/specs/2026-12-14-vulnerability-scanning-design.md`.

Everything is **off until the `vulnerability_scan` sub-switch is on** (RMM settings, features; it needs `inventory_software`). Off, the nightly step returns before it reads or writes a vulnerability table, no socket is opened and the REST routes answer `409 feature_disabled`. Migration `0064_vulnerability_scanning` adds nine empty tables.

## What is checked, and how sure we are

| Inventory source | Matched against | Confidence | Fixed version |
|---|---|---|---|
| `dpkg` on Debian (`Debian GNU/Linux N`) and Ubuntu (`Ubuntu NN.NN`) | OSV `Debian:N`, `Ubuntu:NN.NN[:LTS]`, by package name | high | from the advisory |
| `rpm` on Rocky Linux and AlmaLinux | OSV `Rocky Linux:N`, `AlmaLinux:N`, by package name | high | from the advisory |
| `apk` (Alpine) | OSV `Alpine:vN.N` | high, **but the agent does not report `apk` yet**: comparator and mapping are in, nothing feeds them | from the advisory |
| `registry`, `registry32`, `appx` (Windows applications) | an alias table (`Vuln/Data/windows-cpe-aliases.json`, 13 products to start, plus local rows in `rmm_vuln_alias`) mapping name and publisher to a CPE `vendor:product` | **low** | from the advisory, if the feed has one |
| `snap`, `flatpak`, macOS, anything else | nothing | n/a | n/a |

Confidence is derived, never typed: `high` = a Linux package matched by name in its own ecosystem with a version string the comparator fully parsed; `medium` = the same but the version had to be partly guessed; `low` = every Windows alias match.

**"No findings" is not "clean".** Every scan counts `covered` and `uncovered` packages per device. An uncovered package (a source or OS the engine does not map, a Windows product with no alias, a package without a version) is never reported as free of vulnerabilities. Show the coverage next to every count.

### Accuracy limits, plainly

1. **Debian and Ubuntu advisories are keyed by source package; the inventory reports binary package names.** The engine matches the inventory name against the advisory's package name. For packages whose binary and source names are equal (most of them: `openssh`, `curl`, `glibc`) that is right. For packages whose names differ (`libssl3` is built from `openssl`, `openssh-server` from `openssh`), the advisory is **missed** (a false negative). The agent does not report the `Source:` field yet; until it does (a later slice, a wire protocol change), expect Debian and Ubuntu results to under-report on split packages. This is the largest known gap.
2. **The OS release comes from the display name the agent reports** (`PRETTY_NAME`). A release the engine cannot read (`Debian GNU/Linux trixie/sid`, a derivative, RHEL, CentOS Stream, Oracle Linux, SUSE) is `uncovered`.
3. **Distribution backports are respected, not guessed at**: the fixed version of an advisory is the distribution's own, compared with the distribution's own version rules. An installed version newer than the fixed one is not affected. A package from a third-party repository with a version the distribution never shipped can be mis-ordered.
4. **Windows matching is by name pattern and is low confidence.** It finds a product only if an alias names it; a product renamed by its vendor, a per-user install under a different name, or a version string with a build tag that the numeric comparator strips can be missed or matched wrongly. Advisories for the CPE path must come from an imported bundle (the NVD downloader is a later slice; `vuln_nvd_enabled` is reserved and off).
5. **Unfixed advisories** (no `fixed` event) are reported with `fixed_version = null`. They stay open until the advisory is withdrawn or the package is removed.
6. **Severity** is the CVSS v3 base score from the advisory when it has one, else the advisory's own severity word, else `unknown`. It is not a measure of exposure on your network. `exploited` is separate: the CVE is in the CISA Known Exploited Vulnerabilities catalogue.
7. **The cache is only as fresh as the last sync.** `feed.stale` is true when no source succeeded within `vuln_feed_stale_days` (3) or the feed was never synced; show it.
8. **The first sync of a large ecosystem is slow by design.** Records are written one at a time inside the nightly time budget (`vuln_sync_budget_s`); a big archive can need several nights to load completely, and findings are only as complete as what has loaded so far (`feed.sources[].last_success_at` is set only when an archive finished). A bulk loader is a later slice.
9. **OSV archive URLs and the KEV URL are built from the public bucket layout and were not exercised against the live servers in this slice** (no live calls in tests, by rule). Run `php scripts/vuln-feed.php export --ecosystem <one in use> --out /tmp/check.zip` once on a connected host before relying on the online sync (it downloads exactly what the sync downloads).

## Privacy

Core downloads public advisory files. It does not upload anything about your devices: no per-package query is ever made, the request is one URL on an allow-listed host and an optional `If-None-Match` ETag. Package names and versions are compared locally. The only URL parts that depend on your fleet are the OSV ecosystem names (`Debian:12`, `Ubuntu:22.04:LTS`), which reveal which distribution releases you run, not how many devices or which packages. A test records every request of a full sync over a multi-device database and asserts that no host name, serial, package name, client or address appears in it.

Egress rules (`Feed\FeedUrls`, `Feed\CurlVulnFeedFetcher`): HTTPS only; hosts `osv-vulnerabilities.storage.googleapis.com`, `www.cisa.gov`, `services.nvd.nist.gov`; no credentials, port, query or fragment in the URL; the resolved address vetted by `UrlPolicy` and pinned; no redirects; 400 MB cap; fixed User-Agent. Set `vuln_feed_offline` to 1 and Core never opens a socket for this feature.

## Feeds

| Source | Used for | Cadence |
|---|---|---|
| OSV per-ecosystem archive `https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip` | advisories, only for the ecosystems the active Linux devices run | at most once in 20 hours, conditional on the stored ETag (304 loads nothing) |
| CISA KEV `known_exploited_vulnerabilities.json` | the `exploited` flag, joined through the advisory's CVE aliases | with the OSV sync |

A failing source is recorded (`rmm_vuln_feed_state.last_error`) and skipped; a 429 or 503 stops the run; cached data is never deleted by a failure. The load is streamed entry by entry and resumable inside the time budget `vuln_sync_budget_s`.

### Offline import (air-gapped installs)

`FeedBundle::export()` (run on a connected host with `php scripts/vuln-feed.php export --ecosystem Debian:12 --out bundle.zip [--secret-key-file key]`) writes a zip with a `manifest.json` (format, creation time, one SHA-256 and size per part) and the parts. `php scripts/vuln-feed.php inspect --bundle bundle.zip [--trusted-key BASE64] [--allow-unsigned]` checks a bundle without a database; `php scripts/vuln-feed.php keygen` makes a signing key pair. `FeedBundle::import()` (an edition calls `VulnActions::importBundle()`) verifies every hash and size **before loading anything**, then loads through the same `FeedLoader` as the online path. An Ed25519 signature over the manifest is optional: a bundle with no signature is refused unless the caller passes the unsigned flag (audited); a signature that does not verify against a trusted key is always refused. The project does not publish a signed bundle yet (open question in the design); an operator signs their own.

## The nightly step

`RmmModule::housekeeping()` calls `VulnService::housekeeping()` while the switch is on and the load shed level is 0 (under load the whole step is deferred, not dropped):

1. sync the feeds if the last attempt is older than 20 hours (skipped in offline mode);
2. scan up to `vuln_scan_batch` (500) devices within `vuln_scan_budget_s` (120): those never scanned, those whose software report is newer than their last scan, and those not scanned for a day (a mute may have expired). A device whose software, mute rules and the feed generation are unchanged is skipped by a fingerprint, so a normal night touches a few percent of the fleet;
3. prune `fixed` findings older than `vuln_history_days` (365) and rows of devices that no longer exist.

The scan never runs inside a check-in. Matching is done once per distinct (ecosystem, package, version) and fanned out to the devices that have it.

## Findings

One row per device, installed software and advisory (`UNIQUE (device_id, software_key, advisory_id)`), so a re-scan never duplicates. `status`: `open`, `fixed`, `muted` (false positive), `accepted` (risk accepted). `first_seen_at` is the first scan that saw it and never changes; `last_seen_at` is refreshed at most daily; `fixed_at` is set when the package is upgraded past the fix, removed, or the advisory is withdrawn. A match that returns after `fixed` (a downgrade, a reinstall) reopens the same row (`reopened` + 1). A device with more than `vuln_max_findings_per_device` (5000) findings keeps the worst by exploited, then severity, and says so (`truncated`).

### Mute and accept-risk rules

A rule names an advisory, a software name, or both, covers everything, one client or one device, and always has a reason. An accepted risk **must expire within 365 days**. A muted or accepted finding is never deleted; it is not counted as open and is listed apart (`status=muted`). When a rule expires or is deleted the next scan reopens what it hid.

## Reading it

PHP (an edition's pages): `RmmModule::vulnerabilityReader()` returns `VulnReadModel` (`deviceSummary`, `deviceFindings`, `fleetSummary`, `clientSummary`, `topAdvisories`, `topSoftware`, `advisoryDetail`, `ageing`, `feed`, `mutes`); every method takes the client ids the caller may see (null = all, empty = none; pass what `RmmAuthorizer::visibleClientIds()` answers). `RmmModule::vulnerabilityActions()` returns `VulnActions` (the same reads behind the ability checks, plus `addMute`, `deleteMute`, `rescan`, `syncNow`, `importBundle`; each returns an `ActionResult`).

REST (additive, documented in `docs/rmm/openapi-device.yaml`): `GET endpoint_devices/vulnerabilities`, `.../vulnerabilities/advisories/{id}`, `GET endpoint_devices/app_devices?kind=vulnerability&key=` (the computers behind one entry of `top_software`: paged, searchable, sorted, same scope), `.../vulnerabilities/mutes`, `GET endpoint_devices/{id}/vulnerabilities`, `POST endpoint_devices/{id}/vulnerabilities/rescan`. Writes of rules over REST are a later slice.

### Abilities (no new `RmmAbility` constants)

| Action | Needs | Notes |
|---|---|---|
| read findings, counters, advisories, rules | `rmm.device.view` and `rmm.software.view` | findings derive from the software inventory; a device or client outside the caller's clients is the same 404 as a missing one |
| mute, accept a risk, delete a rule, rescan a device | `rmm.software.manage` at the device's or client's client | a rule for every client needs access to every client |
| sync now, import a bundle | `rmm.admin` | |

An edition that wants its own role (for example "vulnerability manager") maps it onto these three; adding constants later is additive. A policy that does not grant `rmm.software.view` gets `403 forbidden` and learns nothing else.

## Settings

Sub-switch `vulnerability_scan` (default off). Limits (`limits_json`): `vuln_feed_offline` (0), `vuln_nvd_enabled` (0, reserved), `vuln_sync_budget_s` (600), `vuln_scan_budget_s` (120), `vuln_scan_batch` (500), `vuln_feed_stale_days` (3), `vuln_history_days` (365), `vuln_max_findings_per_device` (5000). The feed downloader is the `RmmModule` option `vuln_fetcher` (a `VulnFeedFetcherInterface`); the default is the HTTPS fetcher above, tests use `RivetCore\Testing\FixtureVulnFeedFetcher`.

## What an edition adds

Core ships data and operations, not markup. Nothing is required to leave the feature off. To turn it on an edition:

1. runs migration `0064` (its database-version step; see `docs/EDITION_CHECKLIST.md`) and adds the switch to its RMM settings page;
2. builds the **device Vulnerabilities tab** (counters, coverage "14 of 212 packages are not covered", confidence badges, mute and accept buttons calling `VulnActions`), the **fleet page** (`fleetSummary`, `topAdvisories`, `topSoftware`, filters) and the stale-feed banner;
3. decides ticket and notification behaviour (Core never creates a ticket; the `VulnTicketGatewayInterface` and the `rmm.vuln.*` events of the design are later slices);
4. shows the attribution the data licences ask for (OSV records are CC-BY 4.0 or per source, CISA KEV is public domain) and the privacy statement above;
5. supplies a proxy-aware `VulnFeedFetcherInterface` if it runs behind one, and a way for an operator to run the offline import;
6. schedules nothing new: the step runs inside the existing RMM housekeeping call.

## Tests

No test reads a live feed. `tests/Fixtures/vuln/` holds hand-written records in the OSV schema (README there), `Testing\FixtureVulnFeedFetcher` serves them and records every request, and a guard test fails if the harness wiring can reach the real fetcher. Version comparators are table-driven (`version-vectors.json`: strictly increasing chains whose every pair is checked both ways; the dpkg chains were cross-checked against `dpkg --compare-versions`, the rpm and apk chains were written from the reference algorithms and **not** cross-checked against `rpmdev-vercmp` or `apk version -t` here). Suites: `tests/Unit/Rmm/Vuln`, `tests/Integration/Rmm/Vulnerability*Test.php`.
