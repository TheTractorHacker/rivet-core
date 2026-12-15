# Agent updates: where to look, and how to push one

## Why a device was or was not offered an update

`UpdateService::explainOffer($device)` (technician API: `GET endpoint_devices/{id}/agent_update`) answers in words, with the same evaluator the check-in uses. It returns `offered`, `version`, a `reason` code, a plain-English `message`, the device's rollout `bucket` (0-99) and the release's `rollout_pct`, and one verdict per active release in `candidates`.

| `reason` | Meaning |
|---|---|
| `ok` | the version is offered at the next check-in |
| `updates_feature_off` | the `updates` sub-switch is off on this server |
| `no_build_for_os_arch` | no active release for this device's OS and architecture (or none at all) |
| `wrong_ring` | the release is in the pilot ring and the device is in stable (the device's EFFECTIVE ring: see below) |
| `not_newer` | the release is not newer than the running agent |
| `below_min_version` | the agent is older than the release's `min_version`; an intermediate release must come first |
| `version_marked_failed` | the version failed on this device earlier; clear it, or push the version |
| `outside_rollout` | the device's bucket is not below the release's rollout percent yet (bucket and percent are in the answer) |
| `no_https_service_url` | a hosted release, but the configured service URL is not https |
| `no_binary_stored` | the hosted binary is missing, inactive or no longer matches the release's SHA-256 |

## Pushing one version to one device

`UpdateService::pushUpdate($device, $version, $actor)` (technician API: `POST endpoint_devices/{id}/agent_update_push` with `{"version":"0.9.7"}`; `TechnicianActions::pushAgentUpdate($principal, $deviceId, $version)`) offers one active, hosted release to one device regardless of ring and rollout bucket, and removes that version from the device's `failed_versions` in the same write. It stores `forced_version` in the device's `update_state_json`; `offeredRelease()` honours it. It still requires an active release for the device's OS and architecture, a stored binary that matches the release, a version newer than the one running, `min_version` satisfied and an https service URL (otherwise 422 with the reason above as the code). The marker is removed when the device reports that version `ok`, or `failed` (the version is then skip-listed as usual); a report about another version leaves it. Needs `rmm.device.manage` on the device's client; a device outside the caller's clients is the same 404 as a missing one. Audited as `Agent Update Pushed`.

The download endpoint (`agent_update`) reads the release table directly instead of the shared read cache, so a device that was just offered a release can fetch it even when a rollout change has not reached every cache yet.

## Where the logs are

Device side. The agent writes an update's story to its ordinary log at info, warn and error level: `update offered but jobs are running; will apply it when they have finished`, `update attempt failed (temporary); will try again`, `update failed` (with the error, for example `download: HTTP 404`), `update staged and activated; restarting`, `agent update failed and was rolled back`. There is no separate update log on either platform.

- Linux: the agent logs to stderr, which systemd sends to the journal. `journalctl -u rivetit-agent` (add `-n 200 --no-pager`, or `-f` to follow). The state directory is `/var/lib/rivetit-agent`: `update.json` there is the probation state while an update is being confirmed, and next to the executable `*.new`, `*.prev` and `*.failed` are the staged, previous and rejected binaries.
- Windows: the service has no console. It writes to `agent.log` in the state directory, `%ProgramData%\RivetIT\Agent\agent.log` (rotating, 5 MiB), mixed with everything else the agent logs; filter for `update`. There is no dedicated update log. The Windows Application event log (source `RivetIT Agent`) only receives a fatal start-up refusal, not update progress. `install.log` in the same directory is the installer's own log.

The result also travels to the server on the next check-in (`update_result`: version, `ok`, `failed` or `rolled_back`, detail up to 300 characters) and is kept in the device's `update_state_json` (`last`, `failed_versions`, `forced_version`).

Server side, audit events: `Agent Update Downloaded` (one per device and release an hour), `Agent Update Failed` (the device reported failed or rolled back), `Agent Update Failures Cleared` (an administrator cleared the failure marks), `Agent Update Pushed` (device id, version and actor).

The ring all of this uses is the device's effective ring: the ring a policy gives it (`agent.ring`, only while the `policies` sub-switch is on) when one is set, else its own stored ring. `UpdateService::withEffectiveRing()` decides it and the check-in manifest, the `agent_update` download, `explainOffer()` and the technician explain endpoint all call it, so a device that is offered a release can always download it. A forced (pushed) version ignores the ring entirely.
