# ClamAV provider

## Overview

`RivetCore\Security\ClamAv` is the ClamAV provider of the Security module (lane #209 to #213, agent side #202 and #203). ClamAV is an open
source scanner that stays a **separate program** on each device (it is GPL): Rivet only starts `clamscan`, `clamdscan` and `freshclam` (and reads
`systemctl is-active` on Linux). Nothing is linked, no socket protocol is spoken and no ClamAV code is bundled.

**What it is not.** It is not an EDR. Scans are on demand or scheduled; there is no real-time blocking, no on-access scanning, no behavioural
detection and no automatic response. The one response is moving a file into the agent's quarantine when a person asks for it. The configuration
adapter does not offer `OnAccess*` settings, `VirusEvent` or any hook that runs a program.

- **Owns:** `clamav_job`, `clamav_quarantine`, `clamav_schedule`, created by migration `0068_clamav` (additive, idempotent, writes no row).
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
| `ClamAvService` | queues the jobs, applies reports (device state, findings, quarantine records), ledger in `clamav_job` |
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
- `clamav_scan`: each infected file becomes a `SecurityFinding` (severity high, kind `malware`, the same file and threat on a later scan is the same finding); counters go to `clamav_job`. A scan never resolves findings by itself.
- `clamav_quarantine`: a record in `clamav_quarantine`; the finding it answers is resolved. A restore marked as false positive ends in `false_positive`, a plain one in `restored`, a delete in `deleted`. A failed job changes nothing.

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

Through `SecurityAudit`: `clamav.<scan|status|quarantine|restore|delete|false_positive>.requested` when a job is queued and
`clamav.quarantine.<quarantined|restored|false_positive|deleted>` when a record changes. Metadata holds ids and job types, never a path, a threat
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

## Security notes

- Secrets only through the sealed integration store; the only secret field is `freshclam.HTTPProxyPassword`, which is masked in every preview and never read back from a device.
- No path or threat name is written to the audit log. Findings hold a summary (threat and path); the file never leaves the device.
- The quarantine directory is under the agent's state directory (root or SYSTEM only). Moving a file is a request from a person with `security.manage`; nothing is quarantined automatically.
- The output of a scan over a directory tree cannot be trusted line by line: the scanner prints a file name as it is, and a name (or a directory name) with a line break can look like the result line of another file. Measured with clamscan 1.4.7: a directory called `x ERROR` plus a line break, holding `etc/shadow` with the EICAR test file, makes it print `/etc/shadow: <signature> FOUND`. So every path of the first run is only a candidate. After the scan the agent lists the candidates that are regular files with clean absolute paths (opened without following links; device, inode and SHA-256 noted), writes them to a private list file and scans exactly that list in one more run (the daemon client when clamd is up, so the signatures are not loaded twice). Every name in that output is one the agent chose. A finding is verified (no `unverified`, with its `sha256`) when the second run reports it infected and it is still the same file. A finding that could not be verified is kept with `"unverified": true`, never dropped; `verification` says how the second run went (`complete`, `partial`, `failed`). The job's `max_minutes` is shared: four fifths for the first run, the rest for the second; with no time left, or more than 1000 candidates, the findings stay unverified.
- A finding's `path`, an item's `original_path` and `sha256` are not passed through the output redaction (a file called `password=1.exe` must stay nameable); everything else in a ClamAV result still is.
- Windows quarantine and restore hold the directories without sharing write access, open the file without following reparse points, check the final path of every handle, rename by handle (the file that was hashed is the file that moves, relative to the held destination directory handle; no path is looked up again, and a system that cannot do that relative rename refuses the move as `relative_rename_unsupported` instead of using a path). Before each rename the agent puts a placeholder file of its own (delete on close) in the destination directory through the held handle and keeps it open until the rename is done, because a directory that is not empty cannot be turned into a junction or mount point; the directory is checked to be plain after that and the renamed file's final path is checked afterwards. A file that nevertheless did not arrive in the held directory is renamed back, or copied back and deleted through its handle, and the job fails with `misplaced_file` (a reason of its own, so that somebody looks at the device); the file is never lost and give a restored file the ACL it had (recorded as SDDL), not the private one of the quarantine. The Windows tests run in CI (job `windows-test`) on a real Windows runner; they have not been run by hand on other Windows versions, and the daemon (`clamdscan`) path was not run on Windows.
- Out of scope here: Linux real-time (on-access) blocking, automatic remediation, Windows service health, and a user interface.

## Tests

`tests/Unit/Security/ClamAv/*` (parameters, config adapter, result parsing, provider, no database), `tests/Integration/Security/ClamAvServiceTest.php`
(migration, switches, jobs, reports, quarantine lifecycle, schedules; needs a scratch database) and `endpoint-agent/internal/clamav/*_test.go` (temp
directories, a fake runner and a fake `clamscan` shell script; no ClamAV needed).
