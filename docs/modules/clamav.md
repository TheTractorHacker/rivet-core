# ClamAV provider

## Overview

`RivetCore\Security\ClamAv` is the ClamAV provider of the Security module (lane #209 to #213, agent side #202 and #203). ClamAV is an open
source scanner that stays a **separate program** on each device (it is GPL): Rivet only starts `clamscan`, `clamdscan` and `freshclam` (and reads
`systemctl is-active` on Linux). Nothing is linked, no socket protocol is spoken and no ClamAV code is bundled.

**What it is not.** It is not an EDR. Scans are on demand or scheduled; there is no real-time blocking, no on-access scanning, no behavioural
detection and no automatic response. The one response is moving a file into the agent's quarantine when a person asks for it. The configuration
adapter does not offer `OnAccess*` settings, `VirusEvent` or any hook that runs a program.

- **Owns:** `clamav_job`, `clamav_quarantine`, `clamav_schedule`, created by migration `0068_clamav`, and `clamav_finding_detail`, created by migration `0076_clamav_finding_detail` (both additive, idempotent, write no row; **editions must run Core's migrations**).
- **Off by default:** the `clamav` switch needs `security_config` and `security_providers`. With any of them off, `ClamAvService` queues nothing,
  `ClamAvScheduler::runDue()` does nothing and no query is made. The job types exist only when the host calls `ClamAvJobTypes::register()`, so a
  server that never does has exactly the job types it had.
- **Tenant-scoped:** every statement filters on `client_id`; a device or item of another client is refused as "not held".

## Contracts an edition must implement

- Everything the Security foundation needs (access policy for `security.view` and `security.manage`, a secret envelope).
- **Wiring** (done by `RmmModule` since the Security wiring lane, see [security-api.md](security-api.md)): `ClamAvJobTypes::register()` runs on the first job type lookup while the `clamav` switch is on; the `JobService::onJobFinished()` listener calls `ClamAvService::applyJob()` for `clamav_*` jobs; housekeeping calls `applyPending()` and `ClamAvScheduler::runDue()`; `ClamAvProvider` is on the `ProviderRegistry` (built with a `SecurityDeviceStateStore` that has no access policy: the provider answers for Core). An edition that builds these services itself follows the same recipe. The REST routes are `clamav/...` in [security-api.md](security-api.md).
- The endpoint agent must be a build that contains `internal/clamav` (it announces `clamav:status`, `clamav:scan`, `clamav:quarantine`).

## Key classes

| Class | Job |
|---|---|
| `ClamAvProvider` | implements `SecurityProvider`: discover, version, health (per device, and a summary per client), config schema, render, deploy plan, actions, events (findings), upgrade info |
| `ClamAvJobTypes`, `ClamAvProtocol` | the job types `clamav_status`, `clamav_scan`, `clamav_quarantine`, strict parameter allow-lists, limits and the capability names |
| `ClamAvService` | queues the jobs, applies reports (device state, findings, quarantine records), ledger in `clamav_job`; records a quarantine, restore or delete that did not go through |
| `FindingDetailStore`, `FindingDetail`, `FindingOutcome` | what is kept about one finding beyond its row (scan hash, mark, last outcome) and the fixed sentences for it |
| `ClamAvScheduler` | recurring scans, one row per device |
| `QuarantineStore`, `QuarantineRecord`, `QuarantineStatus` | quarantine metadata; status `quarantined`, `restored`, `false_positive`, `deleted` |
| `ScanRequest`, `ScanResult` | what to scan, and the validated report |
| `ClamAvConfig` | adapter for `clamd.conf` and `freshclam.conf`: closed list of settings, validation, renderer, tolerant parser |

## How it works

**Signed jobs.** Every action is one of three job types in the existing signed job contract (see [jobs.md](jobs.md) and `docs/rmm`): no shell, no
script, no free-form command. Parameters are flat scalars checked twice (`ClamAvJobTypes` on the server, `internal/clamav/params.go` in the
agent, which refuses unknown keys, relative paths, `..`, doubled separators and ids that are not 32 hex characters). A list of paths travels as one
string with one path per line. `clamav_quarantine` is `destructive`: offered at most once and never re-sent after a lost acknowledgement. The
agent runs them under `disable_remote` (a local switch off withdraws them and their capabilities).

| Job | Params | Agent does |
|---|---|---|
| `clamav_status` | none | finds the programs in fixed directories, `clamscan --version` (version, signature number and date), service state of the daemon and freshclam |
| `clamav_scan` | `paths`, `recursive`, `max_findings`, `max_minutes` | `clamdscan` when the daemon is up and the scan is recursive, else `clamscan`; never `--remove`, `--move` or `--copy`; symbolic links are not followed; cancelling the job stops the process tree |
| `clamav_quarantine` | `action` (`quarantine`, `restore`, `delete`, `list`) with `path` or `id` | moves one regular file (never a link or directory) into `<state dir>/quarantine` (mode 0700, payload 0600, no execute bit) with a sidecar holding the original path, size, SHA-256 and mode. No component of the path may be a link (symbolic link, junction, mount point; refused as `link_in_path`: name the real path); the parent is opened without following links and the file is read, hashed and moved through that handle. A file with other hard links is quarantined by its scanned name only (the other names are never followed or changed) and the record carries `hard_linked`, the number of other names: copies of it remain. A restore gives back the recorded owner, group and mode, set on the open file before it gets its final name. The agent announces `clamav:sha256` when it checks the hash. An optional `sha256` (64 lower-case hex, the hash a scan reported for the finding) makes the job refuse a file with another hash (`sha256_mismatch`). The job moves only a file that the scanner calls infected at that moment: the file is hashed, scanned alone by its name (`not_infected` when it is clean, `scan_unavailable` when there is no scanner, `scan_failed` when the scan did not finish, `path_not_clean` for a name with a control character), then opened again and must be the very file that was scanned (device, inode, hash; `changed_during_move` otherwise). So a finding forged by an older agent or a hostile file name cannot move a clean file. Restore never replaces an existing file and never creates directories; a move across file systems is a checked copy |

Restore goes only to the original path: there is no destination parameter. It refuses to overwrite, never creates a directory, and refuses when
the payload's hash differs from the sidecar (tampering). A restored file never has an execute bit.

**Reports.** `ClamAvService::applyJob()` applies a finished job once:

- `clamav_status`: `SecurityDeviceState` (installed version, service health, signature date as `signaturesUpdatedAt`). Not installed is an answer: version null, health unknown.
  `ClamAvProvider::deviceHealth()` says Down when not installed, Degraded when a service is not running or signatures are older than three days.
- `clamav_scan`: each infected file becomes a `SecurityFinding` (severity high, kind `malware`, the same file and threat on a later scan is the same finding); counters go to `clamav_job`. A scan never resolves findings by itself. See "Results that cannot be trusted" below for the entries a scan flags and for detections it cannot list.
- `clamav_quarantine`: a record in `clamav_quarantine`; the finding it answers is resolved, unless other hard links remain. A restore marked as false positive ends in `false_positive`, a plain one in `restored`, a delete in `deleted`. A job that did not go through changes nothing about the item but is recorded (see "When a quarantine, restore or delete does not go through").

### Results that cannot be trusted

An agent from before the change below sends none of these fields and everything works exactly as it did (finding, title, external id, status, no detail row).

| Agent says | Core stores | Shown as |
|---|---|---|
| `findings_ambiguous` on the scan (the scanner's output could not be read with certainty, for example a file name with a line break) | a finding with external id `cl:<device id>`, kind `malware`, severity high, open, title `Detections on this device could not be listed (...)`, one per device | not a file: "detections that could not be listed"; the scan's ledger result is `infected` even when the count is 0 |
| infected count above the number of listed findings (cap hit, entries unreadable) | the same `cl:` finding, the title says how many files are beyond the list | the same |
| `"unverified": true` on one finding (any value but absent, null or `false` counts as true) | a finding with external id `cu:<sha1>`, kind `malware`, severity high, open, title `Unverified detection: <threat> in <path>`; its detail row has `unverified` 1 | "Unverified, not confirmed". Never dropped, never counted as clean, never offered for quarantine (`requestQuarantineOfFinding()` refuses it) |
| `sha256` on a finding (64 hex; anything else is dropped, the finding is kept) | `clamav_finding_detail.sha256` | not shown; used for the hash check |

- The kind stays `malware` for all three marks on purpose: an overview that counts threats by kind (`SecurityOverviewOptions::$threatKinds`) keeps counting them, so no list, count or overview can read as "no detections". The mark is in the external id prefix: `FindingOutcome::markOf($finding)` returns `confirmed` (`ca:`), `unverified` (`cu:`), `unlisted` (`cl:`) or `''`.
- The `cl:` finding is never closed by a later scan (a scan never resolves findings): a person resolves it after checking the device. It reopens when a later scan flags the device again.
- `ScanResult` gains `findingsAmbiguous`, `confirmedFindings()`, `unverifiedFindings()`, `unlistedCount()` and `unlistedDetections()`; `state()` is `infected` for a flagged scan. A finding entry has `path` and `threat`, plus `unverified` (true) and `sha256` only when the agent sent them. For an unverified entry the characters that reorder or hide text (bidirectional controls, zero width characters) are removed as well as control characters.

### Proof, late results, time and scoping (second round)

- **Proof per finding.** A finding entry carries `verified: true` when the agent confirmed it by a separate scan of exactly that file. Core records it on the finding's detail row (`clamav_finding_detail.verified`, migration 0077) and only that record makes a finding **confirmed**: `FindingOutcome::markOf($finding, $detail)` returns `confirmed` for a `ca:` finding only when `$detail->verified` is true, and `unverified` for every other `ca:` finding, including every finding stored before the record existed (rc.90 and earlier wrote `ca:<sha1>` with `<threat> in <path>` and no proof; old titles are not rewritten). Without `$detail` a `ca:` finding reads `unverified`; `ClamAvService::findingMark($finding)` reads the detail itself. A finding entry with neither `verified` nor `unverified` (an older agent) is unproven: it keeps its `ca:` external id (identity stays stable, no duplicate), its title starts with `Unverified detection: ` and its detail row has `unverified` 1. `ScanResult::unprovenFindings()` lists them and `confirmedFindings()` returns only entries with `verified` true and not `unverified`. A later scan that proves the finding sets the record.
- **Who may be asked to quarantine.** `ClamAvService::canQuarantine($device, $finding)` is the one rule (`requestQuarantineOfFinding()` and `requestQuarantine()` use it): `null` when a quarantine can be offered, else a reason code: `not_clamav_finding`, `unlisted` (`cl:`, never), `unverified_entry` (`cu:`, never) or `agent_update_required` (the device did not announce `clamav:verified`, whatever the mark). `FindingOutcome::blockText($code)` is the sentence to show; for `agent_update_required` it is "Update this computer's agent to use quarantine." No `clamav_quarantine` job is ever created for a device that did not announce `clamav:verified`, with or without a finding. Capabilities: `clamav:sha256` (hash check on quarantine) and `clamav:verified` (the agent scans the file again before it moves it).
- **Counts.** A count that is present but negative, above 2,000,000,000 or not an integer reads as 0 and flags the scan as ambiguous, so it never reads as clean. An unreadable report, or an empty report from a succeeded scan job, creates the `cl:` finding.
- **Late and timed-out scans count.** A report that arrives after the job timed out or expired is applied and audited as `clamav.scan.late`.
- **Server time decides.** The time of receipt (the ledger `ended_at`) is used for every decision; the device's own time is information only, so a device clock set to the year 9999 cannot hide a result.
- **The ignored `cl:` finding reopens** (status `open`, audited) when a later scan reports detections that could not be listed.
- **Scoping.** A quarantine report must answer the action that was asked (otherwise a failure with reason `action_mismatch`); a restore or delete must name the held item of that client and device; findings are looked up by client and device, so a compromised agent cannot resolve another device's finding by sending its id.
- **Cleanups.** A successful restore clears `restore_failed`. Path-keyed alerts close when the file is gone (`not_found`) or the finding is resolved. `clamav_finding_detail` is keyed by `finding_id` alone and follows the finding when a device moves to another client; the alert rows of a moved device are closed by the housekeeping pass.
- **Redaction of job output.** `JobService::report()` redacts ClamAV and configuration job output value by value (`JobService::sanitizeJsonOutput()`): the JSON is decoded first, so text in one field can never swallow another. The fields `path`, `original_path` and `sha256` of ClamAV jobs pass unchanged (a hash is not masked, a file name such as `password=a` is kept); they are still untrusted text for display and logs. Other strings are redacted as before.

- **A report that arrives after the job was given up as lost** (the housekeeping pass applies a lost job without a report after an hour; the ledger `result` is then `no_report`) is applied again, once, when the real report comes; the housekeeping pass applies it too when the report arrived while the listener could not (module off, load shedding, failure).
- **Reports the agent could not send whole** (`output_too_large`, `output_cap_too_small`) are treated like an unreadable report: the `cl:` finding. An entry that cannot be read (no path, empty threat, not an object) flags the scan as ambiguous, so it never reads as clean.
- **Secret-named keys.** In ClamAV and configuration job output every value under a key with a secret-looking name (`password`, `token`, `api_key`, `secret`, ...) is masked whatever its type (string, number, list, object); a key that is itself a secret is masked. Only the three exempt string fields are excepted. The work is bounded: keys that mask to the same text keep the first 20 (`[REDACTED]`, `[REDACTED]_2`, ...), at most 6,000 strings and keys are redacted, a string over 64 KB is masked whole, and the rest is dropped and counted in `_redaction_dropped`.
- **What leaves the application.** The finding title (the text `SecurityAlerter` puts in alerts, tickets and webhooks) shows the path redacted (`Redactor::redact()`). When that differs from the real path the exact path is kept in the finding's detail row (`FindingDetail::$path`, `FindingDetailStore::exactPathOf()`), only for the quarantine and for people who may see findings; quarantine and the hash check use it. Alerts opened by ClamAV carry fixed sentences only, never a path.
- **Older agent with this server.** Quarantine is refused on every device until that device has the new agent (it does not announce `clamav:verified`), also for findings the old agent reported. This is intended. Editions show: "Update this computer's agent to use quarantine." Findings stored before the upgrade read `unverified` until a scan with the new agent proves them.

- **Retries.** An apply that throws gives its claim back and the housekeeping pass applies it again, up to `ClamAvService::MAX_APPLY_ATTEMPTS` (5) failed attempts, then the ledger result is `apply_failed` (audit `clamav.job.apply_failed`, no retry). A claim older than `STALE_APPLY_SECONDS` (15 minutes) with `apply_done_at` still empty is taken back by one conditional UPDATE and counts as an attempt. Applying is repeatable: findings, details and quarantine records are upserts; an alert is keyed on its subject and the bridge's `openAlert()` returns the alert it already has for a key, so a retry opens no second one (a ticket rule of the edition must key on the alert, not on the call).

- **Retry spacing, claims and pending alerts.** After a failed apply the next try waits `APPLY_DELAYS` (1, 5, 15, 60 minutes, 6 hours; `apply_not_before`); after `MAX_APPLY_ATTEMPTS` (6) the job is `apply_failed` and a scan leaves the finding `cs:<device>` (kind `scan_result_lost`) for the device, resolved by a scan that settles it (see above). A claim carries `apply_token`; the housekeeping pass takes back only stale claims that have one. An alert the host's bridge cannot take waits in `clamav_alert_pending` and is opened by `applyPending()`; it does not count as a failed apply. The generic job route refuses the ClamAV job types. When a device is transferred to another client its waiting alerts for the old client are deleted in the same transaction, and made again for the new client only for a finding that moved with it and is still open or acknowledged (the text is rebuilt from the finding's outcome).

**Rollout order.** Editions run migration 0076 before the new code takes in results. Update servers before agents: an rc.90 server treats unverified entries as confirmed. This change must be released before or together with the new agent.

### The hash check

`requestQuarantineOfFinding()` sends the finding's recorded `sha256` with the quarantine job **only** when the device announced `clamav:sha256` (read from the stored check-in state). The result array then has `sha256_checked` true; for any other device the parameter is left out, `sha256_checked` is false and the quarantine runs as it always did. `requestQuarantine(..., $findingId, $sha256)` takes an explicit hash as its last (optional) parameter and uses the recorded one only when the path is that finding's own path. `ClamAvJobTypes::quarantine()` accepts `sha256` on `quarantine` only (64 lower-case hex; refused with `restore`, `delete` and `list`). When the agent answers `sha256_mismatch` the finding stays open with outcome `file_changed`: the file changed after the scan, so scan again.

### When a quarantine, restore or delete does not go through

A job that failed, timed out, expired, was refused or cancelled, or whose report says `ok` false or cannot be read, is no longer ignored. Nothing about the item changes (the finding keeps its status, a record stays held), and:

- **On the finding** (`clamav_finding_detail`, read with `FindingDetailStore::get()`): `outcome` is `quarantine_failed`, `file_changed` (`sha256_mismatch`), `restore_failed` or `delete_failed` (the last two are recorded on the finding of the held record, when it has one), `reason` is a closed code (the agent's `detail` when it is `[a-z0-9_]` only, else the job state, else `unrecognised`; free text from the device is never kept) and the time and job id. `FindingOutcome::describe($outcome, $reason, $links)` returns the sentence to show (fixed text, no device text).
- **In the audit log**: `clamav.quarantine.failed`, `clamav.restore.failed` or `clamav.delete.failed`; metadata `client_id`, `device_id`, `job_id`, `job_state`, `reason`, `finding_id` and `record_id` (null when there is none). No path, threat or agent message.
- **As an alert a person can see** (`ClamAvActionAlerts`, behind the `security_providers` switch): the way `SecurityAlerter` opens one, a row of `security_alert_state` (kind `clamav_action`, provider `clamav`) is written first, then the edition's bridge `openAlert()` is called (so the edition's alert list, notifications and ticket rules apply), then `rmm.security.alert_opened` is published with the **real** `alert_id`, `kind` `finding`, `provider` `clamav`, `severity` `error` (`warning` for hard links), `dedupe_key`, `title` and the extra fields `finding_id` (or null), `action` (`quarantine`, `restore`, `delete`) and `reason`. The bridge alert key is `security:<client>:<dedupe key>:<episode>`; the message is `Security (clamav): ClamAV: <fixed sentence>`.
- **One alert per subject, not per attempt.** Dedupe key `clamav:finding:<finding id>` for a quarantine of a finding, `clamav:record:<record id>` for a restore or delete of a held item, `clamav:path:<sha1 of device and path>` for a quarantine without a finding. While an alert of that key is open a retry that fails again opens nothing (the finding's outcome and the audit log still record every attempt). The alert is closed (bridge `resolveAlert()`, `resolved_at`, `rmm.security.alert_resolved`) when a later quarantine, restore or delete of the same subject succeeds, and by the housekeeping pass (`ClamAvService::applyPending()`) when its finding was resolved or ignored. `SecurityAlerter` ignores rows of this kind: it neither closes them nor mistakes them for its own alert on the finding, so the finding keeps its detection alert too. The service needs the optional last constructor arguments `$events` (an `RmmEventPublisher`) and `$bridge`; `RmmModule` passes both (`eventPublisher()` and the edition's bridge). Without a bridge no alert is opened and everything else is recorded all the same.

A quarantine that **succeeded while other hard links remain** (the agent reports `hard_linked` on the item, or at the top of the report: the number of other links left, or `true`; absent, `false` and 0 mean none) creates the quarantine record as before, but the finding is **not resolved**: outcome `quarantined_links_remain` with `links_remaining` when counted, an audit entry with `hard_links_remain` and `links_remaining`, and a `warning` event. A later quarantine that leaves no link resolves it and clears the outcome. An agent that refuses such a file (`hard_linked` as the failure code) is a plain failure as above.

**Schedules.** `ClamAvScheduler::create()` stores a device, paths and an interval in hours; `runDue()` queues at most `$limit` scans per pass and skips a
device that already has one waiting or running.

**Scheduled status pass.** Scans are scheduled per device, but a device's ClamAV state (version, signature age, service health) used to appear only after a
technician pressed "Check now". `ClamAvScheduler::runStatusDue($maxAgeSeconds = 86400, $limit = 200)` fixes that: the housekeeping pass (`SecurityScheduler`) runs it
every 15 minutes while the `clamav` switch (and its parents) is on, and queues one signed `clamav_status` job, as the system (`ClamAvService::requestScheduledStatus()`,
source `schedule`, no requesting user; `security.view` is not asked for), for every live device that announced `clamav:status` and has no ClamAV state of its own
client, or one older than 24 hours. Oldest state first, devices without state before any stale one, at most 200 per pass (the rest follow on the next pass).
It never queues a second status job for a device that has one queued or running, and a device whose status job failed, expired or was lost is not asked again for an
hour (no retry loop for an offline machine). Skipped silently and counted: a device that never announced `clamav:status` (an old agent, or one that withdrew its remote
features), a revoked, retired, rejected, pending-approval or panel-only device. A device the job service refuses is counted as `refused` and left alone; a refusal
because the `jobs` or `clamav` switch is off ends the pass. The summary `{queued, already_waiting, skipped_unsupported, refused, capped}` is returned by `runStatusDue()`
and reported by `SecurityScheduler::run()` as `security_clamav_status_queued`, `_already_waiting`, `_unsupported`, `_refused` and `_capped` (for the edition's cron log);
the time of the last pass is `last_run_at` of the `security_job_run` row named `clamav_status`. The state age and the pass limit are constructor options of
`SecurityScheduler` (`$statusMaxAge`, `$statusLimit`, `$statusEvery`). An answered job is applied by the existing `applyJob()` path; a "not installed" answer is a state too.

**Configuration adapter.** `ClamAvConfig` manages a closed list (`clamd.MaxThreads`, `clamd.ExcludePath`, `freshclam.Checks`, `freshclam.DatabaseMirror`,
and so on, see `schema()`). Anything else, including `Include`, `User`, `TCPSocket`, `VirusEvent`, `OnUpdateExecute` and `OnAccess*`, is refused. Values are
typed and single line. `render()` is deterministic and masks the proxy password; `parse()` reads a file from a device, keeps known settings typed and
only names the unknown ones (their values are dropped). The provider's `deployPlan()` is a list of steps (backup, write, validate, reload, verify)
that the configuration phase turns into jobs; it queues nothing itself.

## Audit

Through `SecurityAudit`: `clamav.<scan|status|quarantine|restore|delete|false_positive>.requested` when a job is queued,
`clamav.quarantine.<quarantined|restored|false_positive|deleted>` when a record changes and `clamav.<quarantine|restore|delete>.failed` when a job did not go through. Metadata holds ids and job types, never a path, a threat
name or a secret.

## Configuration

Switches `security_config`, `security_providers`, `clamav` in the RMM `features_json`; `jobs` must be on to queue anything. Abilities are the foundation's:
`security.view` (status), `security.manage` (scan, quarantine, restore, delete, schedules).

## Agent (Go, `endpoint-agent/internal/clamav`)

Linux and Windows. Programs are looked up only in fixed directories (Linux `/usr/bin`, `/usr/local/bin`, `/usr/sbin`, `/usr/local/sbin`,
`/opt/clamav/bin`; Windows `Program Files\ClamAV`, `Program Files\ClamWin\bin` and the x86 variants), never through the environment's PATH. Windows detection
is best effort and only reports the installation and version: there is no Windows service query. The signature date printed by ClamAV has no time
zone and is taken as UTC, so it can be off by the machine's offset (it is a freshness indicator). One scan runs at a time per machine (`busy`).

## Fails how

Bad parameters: the agent refuses before anything runs (`invalid_params`); not installed: `not_installed`; a scan error (exit 2) fails with the first line of
stderr (cut, single line); cancelled and timed-out scans report `cancelled` and `timeout`. On the server, a refused request returns
`['ok' => false, 'error', 'code']` (`feature_disabled`, `invalid`, or the job service's own code); a refused ability is `AccessDenied`; bad input to
`ScanRequest` or `ClamAvConfig::render()` throws `InvalidArgumentException`.

## What an edition should show

- **RivetIT and RivetMSP, finding lists and device pages:** use `FindingOutcome::markOf()` to label a finding. `unverified`: "Unverified detection, not confirmed" and no Quarantine button. `unlisted`: "Detections that could not be listed on this device" with the title as the reason, no file path, no Quarantine button. Anything with a recorded outcome shows `FindingOutcome::describe()` next to the finding (for `quarantined_links_remain` also that the finding is still open).
- **Counts and overviews:** the three marks are kind `malware` and open, so they stay in threat counts; never turn them into "0 detections" or "clean". A scan whose ledger `result` is `infected` is not clean even when `infected_files` is 0.
- **Marks and quarantine:** use `ClamAvService::findingMark()` (or `FindingOutcome::markOf($finding, $detail)`): `confirmed` only with the proof record, everything else `ca:` is `unverified`. Show the Quarantine button when `canQuarantine()` returns null; when it returns a code show `FindingOutcome::blockText($code)` instead (for `agent_update_required`: "Update this computer's agent to use quarantine."). Do not copy the rule.
- **Quarantine button:** the optional `sha256_checked` in the request result says whether the hash check ran; on `file_changed` offer "Scan again".
- **Output:** every string from the device (titles, paths, threat names) is stored with control characters removed and cut to length, nothing more. Escape it when it is rendered, as before.
- **Alerts:** `RmmModule` wires the alert (nothing to do for an edition that uses the module). A failed quarantine, restore or delete shows in the edition's alert list as `Security (clamav): ClamAV: <sentence>`, once per finding or held item, and closes itself.

## Security notes

- Secrets only through the sealed integration store; the only secret field is `freshclam.HTTPProxyPassword`, which is masked in every preview and never read back from a device.
- No path or threat name is written to the audit log. Findings hold a summary (threat and path); the file never leaves the device.
- The quarantine directory is under the agent's state directory (root or SYSTEM only). Moving a file is a request from a person with `security.manage`; nothing is quarantined automatically.
- The output of a scan over a directory tree cannot be trusted line by line: the scanner prints a file name as it is, and a name (or a directory name) with a line break can look like the result line of another file. Measured with clamscan 1.4.7: a directory called `x ERROR` plus a line break, holding `etc/shadow` with the EICAR test file, makes it print `/etc/shadow: <signature> FOUND`. So every path of the first run is only a candidate. After the scan the agent lists the candidates that are regular files with clean absolute paths (opened without following links; device, inode and SHA-256 noted), writes them to a private list file and scans exactly that list in one more run (the daemon client when clamd is up, so the signatures are not loaded twice). Every name in that output is one the agent chose. A finding is verified (`"verified": true` and its `sha256`, never together with `unverified`) when the second run reports it infected and it is still the same file. A finding that could not be verified is kept with `"unverified": true`, never dropped. `verification` says how the second run went (`complete`, `partial`, `failed`, or `time_ran_out`: no time was left for the second run, raise `max_minutes`). `ScanResult::$verification` keeps it as one of these fixed codes (`ScanResult::VERIFICATION`; anything else reads as an empty string) so a host can show it. The job's `max_minutes` is shared: the first run may use four fifths, and the second run gets everything that is left when the first ended early; with too little time left, or more than 1000 candidates, the findings stay unverified.
- **The second run's output is read strictly.** Measured with a real clamd 1.4.7 and clamdscan: a listed file that was swapped for a directory makes `clamdscan` (and `clamscan`) walk it and print the files inside, and a name with a line break can print a line that starts with a listed path. Every line before the summary must therefore be either a detection (`<listed path>: <signature> FOUND`) or the scanner's own note about a listed path it could not read (`WARNING: <path>: Can't access file` from clamscan, `ERROR: Can't access file <path>` from clamdscan), and the `Infected files:` count of the summary must equal the detections read. One other line, a missing or repeated summary, or a count that does not match fails the whole second run: every finding stays unverified. The one exception: when the run is refused, the listed paths are looked up on the disk (the scanner's text is not used for this, a file name can shape it), the ones that are no longer regular files (a listed file swapped for a directory that the scanner walked) are left out and the rest is scanned once more, within the time that is left (never more than one extra round); the left-out entries stay unverified. A listed file that is gone makes the scanner exit with 2 (1 when something else is infected); the exit code is not what decides, the lines are, so the other findings are still confirmed.
- **A path the daemon excludes** (clamd `ExcludePath`) reads as clean for `clamdscan` (exit 0, no line; with the per-file output it says `OK`, the same as a clean file), so the agent cannot tell it from a clean file. `clamav_quarantine` then answers `not_infected` (a file the scanner could not read answers `scan_failed` instead, since that is not "clean"), and its message names the exclusion as a possible cause; check the daemon's `ExcludePath` and `clamscan`'s own behaviour (it scans the file and reports it). This is a limit of the scanner, not something the agent can work around.
- **Contract files.** The Go tests write what the agent sends to `endpoint-agent/testdata/vectors/clamav_agent_reports.json` (and `securitycfg_agent_reports.json`) and read `clamav_server_params.json` / `securitycfg_server_params.json`; `ClamAvAgentContractTest` and `ConfigAgentContractTest` read the same bytes through `ScanResult::fromReport()`, `ClamAvProtocol`, `ClamAvJobTypes` and `ConfigAgentJobs`. Regenerate the agent's files with `RIVET_UPDATE_VECTORS=1 go test ./internal/clamav ./internal/secconfig` and review the diff.
- **`clamav:verified`** is announced only because `clamav_quarantine` runs the scan of the file before it moves it and checks that it is the same file (device, inode, hash) after it.
- A finding's `path`, an item's `original_path` and `sha256` are not passed through the output redaction (a file called `password=1.exe` must stay nameable); everything else in a ClamAV result still is.
- Windows quarantine and restore hold the directories without sharing write access, open the file without following reparse points, check the final path of every handle, rename by handle (the file that was hashed is the file that moves, relative to the held destination directory handle; no path is looked up again, and a system that cannot do that relative rename refuses the move as `relative_rename_unsupported` instead of using a path). Before each rename the agent puts a placeholder file of its own (delete on close) in the destination directory through the held handle and keeps it open until the rename is done, because a directory that is not empty cannot be turned into a junction or mount point; the directory is checked to be plain after that and the renamed file's final path is checked afterwards. A file that nevertheless did not arrive in the held directory is renamed back, or copied back and deleted through its handle, and the job fails with `misplaced_file` (a reason of its own, so that somebody looks at the device); when even that fails the file stays where it landed and the message says where, and the record (sidecar) is kept. A restore that fails after the recorded owner, mode and ACL were put on the payload gives the payload its private mode and ACL back, whichever way it failed. The file is never lost; a restored file gets the ACL it had (recorded as SDDL), not the private one of the quarantine. The Windows tests run in CI (job `windows-test`) on a real Windows runner; they have not been run by hand on other Windows versions, and the daemon (`clamdscan`) path was not run on Windows.
- Out of scope here: Linux real-time (on-access) blocking, automatic remediation, Windows service health, and a user interface.

## Tests

`tests/Unit/Security/ClamAv/*` (parameters, config adapter, result parsing, provider, no database), `tests/Integration/Security/ClamAvServiceTest.php`
(migration, switches, jobs, reports, quarantine lifecycle, schedules; needs a scratch database), `tests/Integration/Security/ClamAvResultsTest.php` (migration 0076, an rc.90-style agent, ambiguous and unverified findings, unlisted detections, the hash check, failures, hard links; needs a scratch database) and `endpoint-agent/internal/clamav/*_test.go` (temp
directories, a fake runner and a fake `clamscan` shell script; no ClamAV needed).

- **A restore whose permissions could not be given** (Windows: the recorded ACL cannot be applied, or the inherited entries of a record that has no ACL cannot be set after the rename) is refused, so that a file never ends up with wider access than it had. The job fails with `permissions_not_restored`: the file is moved back into the quarantine (private again) and its record stays, so the restore can be tried again; when the file cannot be moved back it stays where it is with the private ACL and the job fails with `restore_incomplete`. There is no warning field on a successful restore any more. A record without an ACL gets what its directory hands down (set after the rename: inside the private quarantine folder it would get the private entries).
- **Texts and the way to finish a restore.** `permissions_not_restored` says in its message that the file stays in the quarantine, gives its path, and says to fix the cause and restore again, or delete it. `restore_incomplete` (the file could not be moved back) says that the file, private, is at its original path; the agent leaves a marker next to the record, the list shows the item with `"state": "restore_incomplete"`, and a second `restore` of the same id finishes the job: it checks the file's SHA-256 against the record and gives it its permissions. A `delete` of such an item removes the file where it lies (after the same hash check) and the record, never only the record; a file with another hash is left alone (`tampered`) and the record stays. A cross-volume restore whose permissions cannot be given is `permissions_not_restored` too (it was `io_error`).
- **A decoy swapped for a directory and back during the second run** makes that run fail as a whole, and nothing is left out because the disk looks normal again afterwards: every finding of the scan stays unverified. This only denies verification (nothing is ever marked verified wrongly); scan again. It is not worked around with one run per file, which would multiply the load on the scanner.
