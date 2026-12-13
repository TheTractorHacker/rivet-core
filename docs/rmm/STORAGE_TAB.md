# RMM Storage tab: volumes, usage trend, largest directories (issue #149)

Answers "why is this disk full?" without a remote shell. A technician opens the **Storage** tab of a device and sees, per volume, how full it is, how fast it is growing and when it will be full, and the largest directories and files the last scan found, with how much each grew since the scan before.

Not to be confused with [STORAGE.md](STORAGE.md), which is about how the RMM stores its own metric history.

Everything here is **off until the `storage_scan` sub-switch is turned on** (RMM settings, features). Migration 0060 only adds three empty tables (0059 belongs to another change that merges separately).

## What the agent already collected (and what is new)

| Already there | Used for |
|---|---|
| Inventory `disks` (`DiskInfo`: mount, fs, total, free, source, label) | the volume list (through `DeviceVolumes`, which already hides pseudo mounts and groups pools) |
| Metrics `disk` (`DiskMetric`: mount, used %, free, total) and the `disk.utilization` metric history | current figures, the trend and the days until full |
| `disk` check | unchanged; the tab adds a per-volume `warning` flag, it does not raise alerts |
| **New:** the `storage_scan` job | the largest directories and files (nothing in the agent could answer this before) |

## The `storage_scan` job

Wire name `storage_scan` (the issue proposed `storage.scan`; every registered job type is snake_case). Capability `remote:storage` (and the ordinary `job:storage_scan`). Windows and Linux. Withdrawn by the agent's local `disable_remote` switch like the other remote tools. Read only, never destructive, not offered twice.

Parameters (all optional, strict: anything else refuses the job):

| Parameter | Range | Default |
|---|---|---|
| `depth` | 1 to 4 (directory levels below the mount that get a row) | 2 |
| `top_dirs` | 1 to 100 | 20 |
| `top_files` | 0 to 100 (0 = no file list) | 20 |
| `mounts` | at most 16 mount points, each one of the device's volumes | every local volume |
| `budget_s` | 5 to 1800 | 600 |

Result (`v: 1`): `scanned_at`, `depth`, `complete`, `truncated`, and per volume `mount`, `fs`, `total_bytes`, `free_bytes`, `status` (`ok`, `partial`, `skipped`), `reason` (`network`, `denied`, `unreadable`, `time`, `entries`, `cancelled`), `scanned_bytes`, `entries`, `skipped_denied`, `skipped_mounts`, `elapsed_ms`, `dirs: [{path, bytes, files}]`, `files: [{path, bytes}]`.

### How the walk stays cheap and safe

* **One file system.** The walk never leaves the device id of the volume's root, so `/proc`, `/mnt/share`, bind mounts and other volumes are skipped (counted in `skipped_mounts`). On Windows a drive letter is a volume and a junction or mount point is not a plain directory, so it is not entered.
* **Network volumes are skipped** (`nfs`, `cifs`, `smb*`, `sshfs`, `9p`, `ceph`, `glusterfs`, `rclone` ...): somebody else's disk, and a walk over it can hang.
* **Links are never followed**, a hard-linked file is counted once, and on Linux the size is the allocated blocks (a sparse file does not look like it fills the disk).
* **Budget.** A time limit (default 10 minutes, at most 30), an entry limit (20 million per volume) and a duty cycle: the walker works about half the time and sleeps the rest, so it does not compete with the user's disk. When a budget runs out the result is `partial` with the reason, never an error and never silent.
* **Low priority (CPU and IO).** The walk runs on its own OS thread, lowered to the idle end of the scale: Linux `setpriority` nice 19 plus `ioprio_set` best-effort class, level 7 (amd64 and arm64; CPU only on other architectures); Windows `SetThreadPriority(THREAD_MODE_BACKGROUND_BEGIN)` (CPU, IO and memory priority; **Windows-unverified**). The thread is retired when the walk ends (the goroutine exits locked to it), so nothing else in the agent inherits the lowered priority. Other platforms rely on the duty cycle alone.
* **Stalled reads.** A read on a hung device cannot be interrupted, so each volume has a watchdog at `budget_s` plus 15 seconds: the volume is abandoned as `partial` with reason `stalled`, what was found so far is kept, and the scan goes on with the next volume.
* **Huge trees.** The directory table is bounded (200,000 rows) and, when full, pruned to its largest rows, so the biggest directories (recorded last, as ancestors) are never the ones dropped; the top N stays exact.
* **Nothing is read.** Directory entries and sizes only: no file contents, no file names beyond the largest N.
* **Path policy (CORE-AGENT-6).** The agent's `PathPolicy` deny list (`/etc/shadow`, `.ssh`, `.gnupg`, secret-named files, the agent's own state and program folders, the Windows `config` hives and so on) is applied: a denied directory is not entered and never named (counted in `skipped_denied`), and a denied file is never listed even when it is among the largest. A path that is too long, not valid UTF-8 or has control characters is not reported either.
* **Output cap.** The result is trimmed (smaller lists, `truncated: true`) until it fits the job output cap.

Windows is **Windows-unverified**: the Windows files are cross-compiled and vetted only.

## Server

* `rmm_storage_scans`: the last two scans per device (a third deletes the oldest), the sanitised result as JSON. The sanitiser rebuilds the document from an allow-list (known keys, bounded lists, clean numbers), drops any path with a control character, invalid UTF-8 or over 1000 bytes, **drops any path on the deny list (`PathPolicy::isDenied`: `.ssh`, key and credential files, the agent's folders ...) even if the agent reported it**, and runs every path through the redaction used for job output (`password=...` in a path name is masked).
* `rmm_storage_scan_state`: when a scan was last asked for (manual or scheduled); drives the schedule and keeps an agent that cannot scan from being retried every run.
* `rmm_client_storage_scan`: per client `scan_enabled` (default on), `interval_days` (default 7, 0 = on demand only, at most 90) and `warn_pct` (default 90, 50 to 99).
* **Gates, in order:** the role cannot view devices (403), the device is missing or outside the caller's clients (the same 404), asking for a scan without `rmm.remote.manage` is a 403 (audited; the tab is still served without the directory and file lists, `paths_visible: false`), the `storage_scan` switch is off (409 `feature_disabled`), the client switched scans off (409 `client_disabled`). The job output is a "tool job" output: only `rmm.remote.manage` can read it through the generic job views.
* **Audit.** Every manual scan (`Storage Scan Queued`), every scheduled scan (`Storage Scan Scheduled`), every stored result, every denial and every client policy change is audited.
* **Schedule.** `Housekeeping::run()` calls `StorageScanService::runDue()` while the switch is on and the instance is not under load: devices that are linked, active, allowed by their client and have not been asked within the client's interval and that announced `remote:storage` get one job each, at most 25 per run, oldest first. Stored results of devices that no longer exist are pruned.

## REST API (opt-in routes; the default device detail is unchanged)

| Route | Needs | Does |
|---|---|---|
| `GET endpoint_devices/{id}/storage` | device view; `rmm.remote.manage` for the path lists | the tab (below) |
| `POST endpoint_devices/{id}/storage/scan` | `rmm.remote.manage` | scan now: `{depth?, top_dirs?, top_files?, mounts?, budget_s?}` -> 202 `{job_id}`, or 200 `{skipped: "already_queued", job_id}` |
| `GET endpoint_devices/storage/clients/{client_id}` | `rmm.admin` | `{scan_enabled, interval_days, warn_pct, stored}` |
| `PUT endpoint_devices/storage/clients/{client_id}` | `rmm.admin` | any of `scan_enabled`, `interval_days`, `warn_pct`; audited |

The tab document: `empty` (true until the first scan: show "No scan yet, Scan now"), `agent_can_scan`, `pending_job_id`, `last_scan {job_id, scanned_at, complete, truncated}`, `previous_scan_at`, `warn_pct`, and `volumes[]` each with `mount`, `label`, `fs_type`, `used_pct`, `free_bytes`, `total_bytes`, `level`, `warning` (used % at or over the client's `warn_pct`), `trend {points[], slope_pct_per_day, days_until_full, samples}` (null when there is no metric history) and `scan` (null until a scan lists the volume; otherwise the volume's scan result with `delta_bytes` on every directory and file the earlier scan also listed, null otherwise).

`days_until_full` is a least-squares line through the daily means of the last 30 days of `disk.utilization`; it needs at least three days of history, is null when the volume is flat or shrinking (under 0.02 points a day) or would not fill within two years, and is 0 for a volume at 100 percent.

## For the editions

Core has no pages. RivetIT and RivetMSP add a **Storage** tab that calls `$rmm->storageScanActions()->tab($who, $deviceId)` and `->scan($who, $deviceId, $params)`, rendering the document above (the shared RMM UI pieces for the volume bar and the table). Both editions must call `Housekeeping::run()` from their maintenance cron as they already do; nothing else is needed for the weekly schedule. Cleaning up files from the tab is out of scope (a separate follow-up that needs an approval flow).

## Rulings

* **Job name** `storage_scan`, not `storage.scan` - registry names are snake_case and the dot is not in their character set - the cost if wrong is a rename before release.
* **Per-client setting is an opt-out** (default allowed, the global `storage_scan` switch is the opt-in) - an opt-in per client would make the feature unusable on a fleet until every client was edited - the cost if wrong is that an administrator who wants a stricter default sets `scan_enabled: false` for clients before turning the switch on.
* **Sizes are disk usage on Linux** (allocated blocks) and file sizes on Windows - the question is "where did the space go" - hard-linked files are counted once on Linux only.
* **No alert is raised from the scan.** The existing `disk` check keeps owning alerting; the tab only flags `warning`.


Retiring a device deletes its stored scans.
