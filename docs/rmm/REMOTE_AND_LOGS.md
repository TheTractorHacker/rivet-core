# RMM remote tools and log collection (Phases 6 and 8)

Status: built in RivetCore after v1.0.0-rc.10 ([#74](https://github.com/TheTractorHacker/rivet-core/issues/74) remote tools, [#76](https://github.com/TheTractorHacker/rivet-core/issues/76) log collection); migration `0022_rmm_remote_and_logs`; not yet adopted by an edition. Everything here is **off by default** behind three sub-switches, and each switch has its own plain-language warning.

This page is for the person who runs the server. (Installing the MeshCentral agent together with the RivetIT agent, and mapping the node automatically, is described in its own section below: "Install the MeshCentral agent with the RivetIT agent".) The wire contract is [PROTOCOL.md](PROTOCOL.md) (3.2.4, 3.6 to 3.8), the routes are in [openapi-device.yaml](openapi-device.yaml), the engineering notes for editions are in [modules/rmm.md](../modules/rmm.md).

## What you get

| Area | What a technician can do | Switch | Ability |
|---|---|---|---|
| Service manager | list a device's services; start, stop, restart, enable, disable (Windows also: manual) a service | `remote_tools` | `rmm.remote.manage` |
| Process manager | list processes with CPU and memory; end a process by id and name | `remote_tools` | `rmm.remote.manage` |
| Mesh terminal and files | open MeshCentral's terminal or file browser for a device (the same login-token launch as the desktop; RivetIT does not embed MeshCentral, it opens it) | `remote_tools` | `rmm.remote.launch` and `rmm.remote.manage` |
| File download | copy one file from a device to the server, then to the technician | `filetransfer` | `rmm.remote.manage` |
| File upload | send one file to a device | `filetransfer` | `rmm.admin` |
| Log collection | read Windows event-log channels or Linux journald entries into the server, search them, raise alerts on patterns | `logs` | read: `rmm.device.view` + `rmm.job.run_saved`; rules: `rmm.alert.manage`; settings: `rmm.admin` |

Every action is checked on the server on every call (role, then the device's client, then the ability, then the switch), queued as a **signed job** the agent verifies, and written to the audit log with who, what, which device. A technician limited to some clients gets the same `404` for another client's device as for one that does not exist.

## The switches and what they warn about

Turn them on in the remote-tools settings (`GET/PUT endpoint_devices/remote/settings`, `RemoteActions::settings()`); the API refuses to enable `filetransfer` or `logs` unless the request carries `accept_filetransfer_risk` or `accept_logs_storage`, so a client cannot switch them on by accident. The texts are `RemoteSettings::FILE_TRANSFER_RISK` and `LOGS_STORAGE_WARNING`; show them verbatim.

* **`remote`** (since 1.0.0-rc.94): may a remote session be started through Core at all? **On until an administrator switches it off**, on every installation, whatever is stored: before this release nothing read `remote`, and a save of any other switch wrote it as it happened to be, so a stored `false` is no decision. After the first change here, or the first call of `RmmSettings::switchRemoteSessions()` with either value, the value counts, also when an edition saves it with the other switches; a save that does not name it leaves it alone, and no feature preset turns it back on. Ask `RmmSettings::remoteSessionsOn()`, not `features()['remote']`.
  * Off refuses every launch (desktop, terminal, files, every provider) with `409 feature_disabled` and a `Remote Denied` audit line, hides the views from the device page data, and refuses Rivet Console links that were not opened yet. The service, process and file tools have their own switches and go on.
  * **Open sessions are left alone.** They run between the browser and MeshCentral, and Core has no way to end them. A login address that was handed out before stays usable until it expires (`mesh_token_ttl_s`; about an hour with the default). To end everything at once, end the sessions in MeshCentral.
* **`remote_tools`**: a terminal is a shell on the device and a service or process action can interrupt users. `stop`, `restart` and `disable` of a service and every process end need an explicit `confirm`, are queued as destructive jobs (offered at most once, never retried) and are audited. The agent refuses to stop its own service, a short list of critical services, its own process and its parent, system processes and kernel threads, and it re-reads a process's name at the moment of the kill, so a recycled process id cannot end the wrong program.
* **`filetransfer`**: anything in an allowed folder can leave the device, including documents that hold customer or personal data, and a file sent to a device can be a program that runs later. Nothing is allowed until an administrator lists folders (a full path at least two levels deep, per platform; never a whole drive, `/etc`, `/root` or `/home`). A never-transfer list (password databases, private keys, system credential stores, the agent's and the Mesh agent's own program, service and state files) wins over the allow list, on the server and again on the device. **Sending a file (`file_put`, `rmm.admin` only) is root/SYSTEM-equivalent**: the list stops a file from replacing the agent itself or reading credentials, but anything else it does not name (a service unit, a cron job, a scheduled task, a DLL next to a program) runs with full rights later. Grant it like full administrative access to every device in scope. Every request, refusal, completion and fetch is audited, and an `rmm.file.transferred` event is published.
* **`logs`**: log text is stored in your database, for every device that sends it. It is the heaviest optional part of the RMM and it can contain user names, addresses and other personal data. Choose narrow sources, keep retention short and watch the figures in the settings view (`logs_worst_case_bytes_per_device`, `logs_fleet_cap_bytes`, about 600 bytes per entry) before turning it on for a large fleet.

## Limits and caps (all in the settings row, all bounded)

| Limit | Default | Range | What it does |
|---|---|---|---|
| `transfer_max_bytes` | 50 MiB | 1 KiB to 512 MiB | largest file of one transfer; the agent has the same hard cap |
| `transfer_ttl_s` | 24 hours | 10 minutes to 7 days | how long a transfer and its stored bytes live |
| `transfer_store_max_bytes` | 1 GiB | 1 MiB to 100 GiB | the transfer folder's budget; a new transfer is refused (`507 too_large`) when it would not fit |
| `logs_retention_days` | 7 | 1 to 90 | entries older than this are pruned in batches of 2000 (at most 100,000 per housekeeping pass) |
| `logs_device_max_rows` | 20,000 | 100 to 1,000,000 | per-device cap; up to 20 % above it is tolerated between passes, then entries are refused and counted; housekeeping trims the oldest |
| `logs_fleet_max_rows` | 2,000,000 | 1,000 to 200,000,000 | the same for the whole fleet (10 % tolerance) |
| `logs_rate_per_min` | 600 | 10 to 6000 | entries one device may add per minute; the agent applies the same budget and the server enforces it again |
| `logs_interval_s` | 60 | 30 to 3600 | how often an agent ships a batch (a batch is at most 200 entries and 256 KiB) |

Load shedding: log ingest is the first thing given up. At shed level 1 and above the check-in stops offering `logs:collect` and `agent_logs` answers `503 unavailable` with a jittered `Retry-After`; agents keep their bookmark and carry on later. Job reports and file transfer are not shed. See [CAPACITY.md](CAPACITY.md).

## Where the files go

File transfers are stored under the module option `transfer_dir`, or `<binary_dir>/transfers` when only `binary_dir` is set. With neither, transfers answer `409 not_configured` and nothing is stored. The folder should be private to the web user, outside the web root, and on a disk with room for `transfer_store_max_bytes`. Stored files are named `xfer_<random>.bin`; the original name only reaches a response header after it is reduced to `[A-Za-z0-9._-]`.

## Security log presets (1.0.0-rc.22)

For Windows, `logs_collect.presets` names ready-made event selections (account changes 4720/4722/4724/4725/4726, group membership 4728/4729/4732/4733/4756/4757, repeated failed logons 4625, log cleared 1102 and System 104, scheduled task 4698/4702, new service System 7045 and Security 4697, audit policy 4719, new device 6416). They expand into ordinary sources (three, merged per channel), so the caps, retention, rate budget, redaction, rules and the `logs` switch above apply unchanged. Failed logons are aggregated on the device (one entry per five minutes and account or address, from five failures) and that source is offered only to an agent that announced `logs:presets`. The Windows audit policy must be on. Details and the list: [CHANGE_MONITOR.md](CHANGE_MONITOR.md) section 6.

### Compliance baseline (1.0.0-rc.54)

`SecurityLogPresets::complianceBaseline()` lists the presets recommended for compliance: every preset except `win.sec.devices`, which needs the extra audit subcategory "Audit PNP Activity". `frameworkReferences()` maps each preset to the controls it supports (HIPAA 164.312(b), PCI DSS 10.2, CIS Controls 8.2/8.5, NIST 800-171 3.3.1/3.3.2, SOC 2 CC7.2, ISO 27001 A.8.15, NIST CSF DE.CM; indicative, not a certification claim) and `auditPolicyNeeds()` names the Windows audit subcategory each one depends on. The baseline merges into at most the same three sources (Security, System, the aggregated failed logons), so it always fits `MAX_SOURCES` (4); a test pins that no event id is dropped.

**Never chosen is not chosen none.** The settings store a `presets` key only when an administrator saves presets, an empty list included. `RemoteSettings::logPresetsChosen()` reports it. `summary()` (the settings read model, also returned by the remote settings endpoint) gives each entry of `log_presets` the keys `recommended`, `selected`, `frameworks` and `audit_policy`, plus `log_presets_chosen`, `log_presets_baseline` and `log_presets_audit_note`:

| State | `enabled` (what agents are told) | `selected` (what a form shows ticked) |
|---|---|---|
| never chosen | none | the baseline (pre-ticked, not stored) |
| chosen (any list, even empty) | the stored list | the stored list |

Nothing here changes what an agent receives: `agentLogConfig()` follows the saved presets only, the `logs` switch is never turned on implicitly, and an install that saved presets (or none) keeps exactly that. Two ways to store the baseline explicitly: `PUT .../remote/settings` with `compliance_baseline_if_unset: true` (the first enable of log collection: stored only if no choice was ever saved, otherwise ignored) and `RemoteSettings::applyComplianceBaseline($userId, $userName)` / `RemoteActions::applyLogPresetBaseline()` (administrators; adds the baseline to the presets already chosen, keeps every source, idempotent, one `Remote Settings Changed` audit entry, does not touch the `logs` switch).

**Windows audit policy (known limitation).** A preset reads events; it cannot make Windows write them. If the matching Advanced Audit Policy subcategory is off on a device, that preset collects nothing from it. The device protocol does not report the audit policy and is frozen, so RivetIT cannot verify it; the compliance check (`security_log_presets`, requirement type `log_presets_baseline`) judges the saved presets and the `logs` switch only, always with that caveat, and its remediation text reads "Enable preset X (needs Windows audit policy Y)". Turning the subcategories on is a Group Policy or `auditpol` job; see [GPO_TEMPLATES_PLAN.md](GPO_TEMPLATES_PLAN.md) (audit policy subcategories are in its later, optional package).

## Log rules

A rule is a plain filter: severity or worse, a source substring, an optional event id, a phrase, a count within a window, and a severity for the alert. **It is never a regular expression**, so a careless pattern cannot cost the server more than a substring search. A match reports the check `log.rule_<id>` through the existing check evaluator: debounce (a log match is reported enough times to pass it at once), the Phase 3 alerting engine (maintenance windows, dependency and storm control, escalation) and the edition's alert and ticket path all apply unchanged. When the rule has not matched on that device for `resolve_after_min` minutes (or the rule was disabled or deleted), housekeeping reports the check `ok` and the alert closes.

## The Remote button: what the launch URL looks like (1.0.0-rc.17)

The Remote button (desktop), and the Terminal and Files buttons, mint a MeshCentral login token at the click and open

```
https://<mesh>[/<domain>]/?login=<token>&gotonode=<node id, 64 characters>&viewmode=<11|12|13>&hide=<mesh_hide>
```

for example `https://desktop.example.test/?login=<token>&gotonode=qq3fNZ@lJ8VQ$irRjMKB535hzB2i5mWVycToxyC@cF0WWDhnMwvhta9jvcrxaE@x&viewmode=11&hide=31` (a random id of the right shape, not a real device). The same value is in the address bar when you open the device in MeshCentral: `https://<mesh>/?viewmode=11&gotonode=<the 64 characters>`.

| Parameter | Meaning |
|---|---|
| `login` | the login token (AES-256-GCM, minted per click, never stored or logged) |
| `gotonode` | the mapped node's id in MeshCentral's URL form: 64 characters, **without** the `node//` prefix, `@` and `$` literal (see the next section) |
| `viewmode` | 11 = Desktop, 12 = Terminal, 13 = Files (10 = General, not offered) |
| `hide` | MeshCentral's interface bitmask, below. Omitted when the setting is 0, which gives exactly the URL of rc.16 and earlier |

## The node id: three spellings of one value (1.0.0-rc.18)

A MeshCentral node id is 48 bytes (the SHA-384 of the agent's certificate key). It shows up in three spellings, and **only the first one makes `gotonode=` find the device**:

| Spelling | Where you see it |
|---|---|
| 64 characters, base64 of the 48 bytes with `+` becoming `@` and `/` becoming `$`, no padding. MeshCentral's own database writes it `node/<domain>/<these 64 characters>`, `node//...` for the default domain | the address bar of the device page, `gotonode=`; MeshCentral's API |
| 96 hex characters, the same 48 bytes | what some agents print and report (`meshagent -nodeid`) |
| a whole MeshCentral address | what you copy from the browser |

Before rc.18 a hex id was sent to MeshCentral as it was, which MeshCentral does not recognise, so it opened its home page instead of the device. `RivetCore\Rmm\Mesh\MeshNodeId` now converts every spelling: `normalize()` returns the canonical stored form `node/<domain>/<64 characters>` (`node//<64 characters>` on the default domain; a domain in the id is kept), `toUrlForm()` the 64 characters for `gotonode=`, `toHex()` the hex. Input is strict: exactly 48 bytes, the alphabets above (URL-safe base64 is tolerated), no whitespace or control characters inside, at most 2048 characters. A pasted address is only read for its `gotonode` (and never fetched); an address without one is refused.

* **Everywhere an id enters** (the agent's `mesh_agent` report and inventory `mesh_node_id`, `PUT endpoint_devices/{id}/remote/node`, `DeviceRepository::setMeshNode`) it is stored canonical. Ids that only fit the pre-rc.18 rule (`node//` plus 16 to 100 characters of `A-Za-z0-9@$_-`, not 48 bytes) are still accepted and stored as they are.
* **At launch** the stored id is converted again, so a row written before rc.18 works without waiting for the migration. Anything outside `[A-Za-z0-9@$_-]` is percent-encoded; `@` and `$` stay literal, as MeshCentral prints them.
* **Conflicts** (one node claimed by two devices) compare the same node whatever the spelling, including rows still in the old hex form.
* **Migration `0027_rmm_mesh_node_ids`** rewrites `endpoint_agent_mesh_nodes.mesh_node_id` and `endpoint_agent_mesh_agents.node_id` to the canonical form. Unparseable values are left alone; if two devices now resolve to one node the manual mapping is kept and the automatic one is removed and flagged `conflict`; two manual mappings are both kept. Idempotent.
* **Finding the id in MeshCentral:** open the device and copy the address bar, or take the 64 characters after `gotonode=`. Paste either into the Mesh node field.
* **Not verified against a live MeshCentral server** with this exact URL shape; the shape is the one MeshCentral itself shows in its address bar.

**The `hide` bitmask.** Read from MeshCentral's own web page source (`views/default.handlebars`, `args.hide`, checked against the master branch in October 2026): 1 = the masthead (logo bar), 2 = the top bar, 4 = the footer, 8 = the page titles (the tab headings), 16 = the left bar and main menu (the device list), 32 = the back button. **31 = bits 1 to 16: only the device view is left.** That is the value Tactical RMM passes for "Take control", and the default here. Add 32 (63) to also hide the back button. `hide` is OR-ed with any server-wide `hide` of the MeshCentral domain.

**Settings.** Administration, RMM, MeshCentral card: *Hide MeshCentral interface elements* (`mesh_hide`, 0 to 255, default 31; 31 = show only the remote screen, 0 = full MeshCentral) and, optionally, the same for Terminal and Files (`mesh_hide_tools`; empty = same as the desktop; 0 allowed, for example to keep the file browser's surroundings). REST: `GET`/`PUT endpoint_devices/remote/mesh` carry both. Migration `0026_rmm_mesh_hide` adds the two columns; until it is applied the default 31 is used and a save says to run the migration. The launch response JSON is unchanged (`url`, `session_id`, ...); only the URL differs.

**New tab, not blocked.** The edition's JavaScript must open the tab inside the click (a browser blocks `window.open` after an asynchronous request), then navigate it once the launch answers: open `about:blank` synchronously, request the launch, set the tab's location to `url`; on failure close the blank tab and show the error; if the browser refused the tab, show an *Open remote session* link instead.

**Does MeshCentral connect by itself? No (from its source).** In `gotoStartViewPage` the page only selects the device and the view (`gotoDevice(node, viewmode)`); the `AutoConnect` buttons exist only in MeshCentral's debug mode and there is no URL parameter that connects. MeshCentral's own "open in a new tab" link uses the same `?node=...&viewmode=11&hide=16` and also lands on the Desktop tab with a **Connect** button. Expect to click **Connect** once in the new tab. Tactical RMM's "Take control" behaves the same on a plain MeshCentral.

**How to test on a real MeshCentral (UNVERIFIED so far: only a mock server and MeshCentral's source were used).** Sign in to RivetIT, open a mapped online device, click Remote. Expected: a new tab opens at once, ends at the URL above, shows the Desktop view with no MeshCentral masthead, top bar, footer, tab titles or device list, with a Connect button (click it). Then set the hide value to 0 and repeat: the full MeshCentral appears (the old behaviour). If your MeshCentral version differs in what a bit hides, change the number in the setting; nothing else depends on it.

## MeshCentral does not separate clients by itself (security: CORE-14)

Core decides who may press Remote on which device (`rmm.remote.launch` for the device's client), then mints a MeshCentral login token for ONE Mesh account. From that point MeshCentral, not Core, decides what the session can reach, and it scopes only by that Mesh account's rights. Core installs every device into the single Mesh group set in the Mesh agent install settings (`mesh_group_id`). So:

* A technician restricted to client A who launches Remote on one of A's devices gets a MeshCentral session for the Mesh account. If that account can see devices of client B (it can, whenever B's devices are in a group the account has rights to, including the single shared group), the technician can edit the URL (`gotonode`, `viewmode`, drop `&hide=`) and open B's desktop, terminal and files. This also bypasses `rmm.remote.manage` and the `remote_tools` switch, because those are enforced by Core only.
* With the default template (`rivetit-support`, no placeholder) every technician is the same Mesh user. With `{user_id}` each technician is a distinct Mesh user, which gives MeshCentral an audit trail and lets you grant rights per technician, but does not by itself separate clients.

Core cannot enforce client separation inside MeshCentral. The recommended setup for a multi-tenant installation (RivetMSP, or any RivetIT install with technicians restricted to some clients):

1. One MeshCentral **device group per client**, and give each Mesh account rights only on the groups of the clients that technician may reach. Keep the single shared group only if every technician may reach every client.
2. Use the `{user_id}` account template (for example `rivetit-{user_id}`) and create the matching Mesh accounts. Never share one Mesh account between technicians with different client scope.
3. Install each device into its client's group (set `mesh_group_id` per rollout, or move the node in MeshCentral), and map nodes on the device page as usual.
4. Treat `{username}` as unsupported: it was removed because the display name is user-editable (CORE-13).

Token lifetime: `mesh_token_ttl_s` (60 to 3600 s) is honoured since 1.0.0-rc.62 for the login cookie. MeshCentral accepts a token for 60 minutes after its `time` field, so Core back-dates `time` by `3600 - ttl` seconds (never less than the 120 s clock-skew allowance). The stored default of 300 keeps the original ~58 minute window, so an install that never touched the field behaves as before; any other value, for example 600, limits the token to that lifetime. The login token is only needed at the click; MeshCentral keeps its own session afterwards.

## Install the MeshCentral agent with the RivetIT agent

Status: 1.0.0-rc.12, migration `0023_rmm_mesh_agent`; the group id in MeshCentral's own URL form and the pasted-address field came in 1.0.0-rc.15 (migration `0024_rmm_mesh_group_url`). **Optional and off by default.** Wire contract: [PROTOCOL.md](PROTOCOL.md) 3.2.5 and 6.

**Since 1.0.0-rc.27 the Mesh agent installs after the device is approved** (migration `0034`). The tick-box **Also install the MeshCentral agent (after the device is approved)** no longer puts anything of Mesh (address, device group id, pin) into the installer or the command: the server pushes the sealed `mesh_install` job once the device is linked (matched automatically, or approved by an administrator) and its agent has announced it can. The device page shows "Mesh agent: waiting for approval / queued / installing / installed / skipped: reason / failed: reason". It is skipped, with the reason, when remote tools are off or the Mesh settings are incomplete. Installers issued before rc.27 keep the old install-time behaviour described below (and still carry the group id); issue a new installer to get the new one. The manual `install-linux.sh --install-mesh-agent ...` flags still work for hand use.

Remote desktop, terminal and files use your own MeshCentral server (above). This feature saves you a second install: when you issue a RivetIT installer you can tick **Also install the MeshCentral agent**, and the installer, after the RivetIT agent is in place, pulls the Mesh agent for **your** Mesh server and device group and runs it. Afterwards the device reports its Mesh node id; since 1.0.0-rc.31 an administrator confirms it once on the device page (see "Where the node id comes from" below) before "Remote" opens a session on it.

What it does **not** do, on purpose:

* The RivetIT installer never contains a Mesh binary. A MeshCentral agent is specific to one Mesh server and one device group, so it comes from your server, over https, at install time.
* A failure never fails the RivetIT install. If the Mesh download or install fails (wrong group id, Mesh down, certificate mismatch, the installer errors) the RivetIT agent is installed and enrolled as usual, the installer exits 0, and the failure is recorded and shown in the device's Mesh state (`mesh_agent.error`) at the first check-in.
* Uninstalling the RivetIT agent leaves the Mesh agent alone. Add `--remove-meshagent` to remove it too.
* An existing Mesh agent on the machine is never reinstalled or touched by the installer.

### Set it up, step by step

1. **Create the device group in MeshCentral.** Sign in to your Mesh server, My Devices, **Add Device Group**, name it (for example "Acme laptops"), type **Manage using a software agent**. The devices will join this group.
2. **Get the group id (`meshid`).** Open the group, click **Add Agent**, choose **Windows 64-bit** (the installer) and copy the download address it shows. It has this shape (a sample: the `meshid` here is a placeholder, yours is a different 64-character string):

   ```
   https://mesh.example.com/meshagents?id=4&meshid=<<64 characters: letters, digits, @ and $>>&installflags=0
                                                     ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
   ```

   The highlighted part, `meshid`, is the **device group id**. It is 64 characters of base64 (48 raw bytes) in MeshCentral's URL spelling, where `@` stands for `+` and `$` for `/`. It is **not** hex. You can paste into the RivetIT **device group id** field any of these, and the same group results:

   * the **whole download address** exactly as MeshCentral shows it (RivetIT takes only the `meshid` out of it, and reads nothing from the network; if its host is not the MeshCentral address you saved, you get a warning, not an error);
   * the bare 64-character `meshid`;
   * MeshCentral's own `mesh//<64 characters>` form;
   * the 96-character hex form (older RivetIT versions only took this one).

   RivetIT stores the id as hex and also keeps the URL form you gave, and the installer sends the URL form back to your Mesh server exactly as MeshCentral printed it. **Treat the group id as semi-secret, like an invitation key**: anyone who has it and can reach your Mesh server can download an agent that joins the group. If it was exposed, recreate the device group (or its invitation) in MeshCentral to get a new id and save the new one here.
3. **Decide how the installer trusts your Mesh server.**
   * Your Mesh server has a certificate from a public CA (for example Let's Encrypt): **leave the pin empty** when the server certificate is issued by a public CA (the system roots verify it). A Let's Encrypt certificate is renewed about every 60 to 90 days and a pin of it would break at each renewal. "Read the certificate from the server" tells you: it answers *this certificate is publicly trusted: no pin needed* when the certificate verifies against the system roots.

   * Your Mesh server has a private CA or its own self-signed certificate (MeshCentral's default): pin it. Use a pin only in this case. Use **Read the certificate from the server** in the Mesh settings (it connects through the network policy and shows a SHA-384 hash; it is trust on first use, so compare it with the hash MeshCentral shows under My Server, or with `echo | openssl s_client -connect mesh.example.com:443 2>/dev/null | openssl x509 -noout -fingerprint -sha384` run from a machine you trust) and save it. The pin is the SHA-384 (96 hex) or SHA-256 (64 hex) hash of the server's certificate. The installer then accepts exactly that certificate and nothing else.
   * A pin on a certificate that is renewed every few months breaks at each renewal (the leaf hash changes). Pin long-lived self-signed certificates, not auto-renewed ones.
4. **Save the Mesh settings in RivetIT.** MeshCentral enabled, the address (`https://` only), the device group id (paste the address, see step 2), the pin if any. These are the existing MeshCentral settings plus `mesh_group_id` (answered back as the canonical hex `mesh_group_id` and the URL form `mesh_group_id_url`), `mesh_server_cert_pin` and `mesh_auto_map_overwrite` (below). REST: `PUT endpoint_devices/remote/mesh`.
5. **Issue an installer with the box ticked.** Add device, download installer or deployment commands, tick **Also install the MeshCentral agent (after the device is approved)**. If Mesh cannot support it (switched off, not https, no group id) RivetIT says so and creates nothing. The box is remembered for the enrollment token, so the scripted download (`agent_installer`) gives the same installer.
6. **Run it** like any RivetIT installer. On Windows, `RivetIT-Agent-Setup-....exe setup --silent` (or double-click): the RivetIT agent installs first, then `MeshAgent.exe -fullinstall` runs from the file downloaded from your Mesh server. On Linux, `install-linux.sh --fetch-installer ...` or a stamped installer; or with a plain agent `install-linux.sh --server ... --token-file ... --install-mesh-agent --mesh-url https://mesh.example.com --mesh-group-id '<meshid>' [--mesh-cert-pin <hex>]` (quote the `meshid`: it contains `$`). `--no-mesh-agent` skips the Mesh part of a stamped installer.
7. **Check the result** on the device page: the Mesh state shows installed or the error, the node id and whether it was mapped. The audit log has `Mesh Agent Installed` / `Mesh Agent Install Failed` and `Mesh Node Mapped`. The webhook event is `rmm.mesh.agent_installed`.

### Push the Mesh agent to a device that is already enrolled (1.0.0-rc.16)

Status: 1.0.0-rc.16, no migration. Wire contract: [PROTOCOL.md](PROTOCOL.md) 3.2.6. The Mesh options above live only in the stamped installer, so an agent that was installed without them (or that has since updated itself) never installs a Mesh agent. Two technician actions fix that:

| Action | REST | Needs |
|---|---|---|
| Install the Mesh agent on one device | `POST endpoint_devices/{id}/mesh/install` `{force?}` | `rmm.remote.manage`, the `remote_tools` switch, Mesh enabled with an https address and a device group, an agent that announced `job:mesh_install` |
| Install it on a target (tag, group, client, site, policy, `all`, or one device) | `POST endpoint_devices/mesh/install` `{target:{type,id}, force?, confirm:true}` | the same, per client; at most `bulk_run_max` devices |
| Remove it | `POST endpoint_devices/{id}/mesh/uninstall` `{confirm:true}` | `rmm.remote.manage` and the `remote_tools` switch (Mesh settings not needed) |

Why `rmm.remote.manage` and not `rmm.admin`: the same grant that starts the Mesh terminal and the service manager already lets a technician run commands as SYSTEM on the device, so installing the agent of your own Mesh server is no wider than that. The file-transfer upload keeps `rmm.admin` because it writes arbitrary bytes.

* **The caller sends nothing but `force`.** The address, the device group id, the pin and the agent-id and argument tables come from the stored Mesh settings **when the job is created**; a body with any other member is `422`. The signed job carries exactly what a stamped installer's Mesh block carries and no secret beyond it. The device group id is the one semi-secret member; it is kept out of the job row (sealed like a library script's secret parameters, put back only when the job is signed for the device, wiped when it has a result, scrubbed from reported output).
* **Same routine as at install time.** The agent downloads from your Mesh server over https (system roots, or exactly the pinned certificate), with the 64 MiB cap and a content check, runs the installer in a private directory and removes it. A wrong pin, a 404, an oversize body or an installer that fails ends as a failed job with the reason, plus the existing check-in Mesh state (`mesh_agent.error`); the RivetIT agent is never touched. Verified end to end against a mock Mesh server with a real Linux agent, both with the Go fake server (`endpoint-agent/e2e/linux_container_scenario.sh`, in CI) and with the real PHP server and a real systemd (`endpoint-agent/e2e/run_real_agent_proof.sh`, run by hand); not against a real MeshCentral, and the Windows side never ran.
* **Idempotent.** A device that already reports the Mesh agent answers `200` with `skipped: already_installed` (add `force` to run the installer again); a second click while one install is queued or running answers `200` with `skipped: already_queued`. The bulk call can be repeated safely; it counts `created`, `skipped_installed`, `skipped_queued`, `skipped_unsupported` (older agent), `skipped_denied` (no grant for that client) and `skipped_error`.
* **Approval.** The two-person approval queue only knows library script runs. A bulk install larger than `approval_bulk_threshold` (when that is set) is therefore **refused** (`409 approval_required`), never queued around the rule: install in batches by tag or client. With the default threshold of 0 there is no approval rule.
* **Result.** `GET endpoint_devices/{id}/remote/jobs/{job_id}`, the device detail (`mesh_agent`: installed, version, node id, map state, error; and `mesh_install`: `available`, `agent_supports`, `installed`, present only while the install is available), the audit log (`Remote Tool Queued`, `Mesh Agent Installed`, `Mesh Agent Install Failed`, `Mesh Agent Bulk Install`) and the existing webhook event `rmm.mesh.agent_installed`. The node id is mapped by the existing rules (above).
* **Removal** runs the Mesh agent's own uninstaller and nothing else (the RivetIT agent stays). The uninstall flag is `-fulluninstall` on both (as MeshCentral's own script runs it); not verified against a real MeshAgent.

### Where the node id comes from, and how it is mapped

The RivetIT agent reads the local node id at every start and once a day (only on a machine with a Mesh agent, so nothing is run elsewhere). **Until an id has been found it keeps looking**: every 60 seconds for the first 10 minutes after the agent starts, then every 5 minutes for the next 2 hours, then at the daily cadence; it stops as soon as an id is found and reported, and reports again if the id later changes. The loop is cut short to that schedule while a Mesh agent is installed but has no id. Each check-in loop also stats the known Mesh agent paths (nothing is executed), so an agent that appears after the RivetIT agent started (the one-line installer runs the Mesh installer a few seconds after the RivetIT agent starts) is read right away; a finished `mesh_install` job restarts the schedule. Linux locations: `/usr/local/mesh_services/meshagent/meshagent` (+ `.msh`), `/opt/meshagent/meshagent`, `/opt/meshagent*/meshagent` (real directories only), `/usr/local/mesh/meshagent`, plus an absolute path set as `mesh_agent_path` in the agent config (its file name must contain `meshagent`); nothing else is executed. `meshagent -nodeid` needs root (the agent runs as root) and may print banner text, which is ignored; `--nodeid` is tried if `-nodeid` gives no id. The check-in `mesh_agent` block carries an additive `state`: `ready`, `installed_no_node_id` ("Mesh agent installed, node id not read yet"), `not_found` or `error`; the server ignores it today and derives the same from `installed` and `node_id`. The agent asks the Mesh agent (`MeshAgent.exe -nodeid` / `meshagent -nodeid`), then looks for a `.msh` file beside it that records a `NodeID`, then (Windows) the registry; an operator can also set `mesh_node_id` in the agent's config or drop `mesh_node_id.txt` in its state directory. It normalises the result to `node//<id>` and reports it with the Mesh state. The server maps it **only while MeshCentral is enabled** and the id has the right shape:

| Situation | What happens |
|---|---|
| The device has no mapping, or reports a node other than the one it has | **not mapped**; state `needs_approval`, audit `Mesh Node Needs Approval` once. The node id is only what the device says: the server cannot ask MeshCentral who owns it, and a rogue device could otherwise claim another machine's node and receive the technician's remote session. Check the node in MeshCentral, then map it on the device page (a manual mapping); the next report confirms it (`mapped`). (Before 1.0.0-rc.31 this case was mapped automatically.) |
| Same node as already mapped | nothing (`mapped`). This is decided **before** the "another device reports it" test (1.0.0-rc.38): a device that merely reports a node some other device holds can flag itself, never the device that holds it |
| A different node an administrator set by hand | **kept**; state `kept_manual`, audit `Mesh Node Differs` once. With `mesh_auto_map_overwrite` on the report waits for approval like any other (the switch no longer lets a device's own claim replace a mapping) |
| The node is already mapped to **another live device**, or another live device reports it | **refused**; state `conflict`, audit `Mesh Node Conflict`, event `rmm.mesh.node_conflict`. Nothing is moved, whatever the settings say: check which machine really owns the node (a cloned image carries the same node id) |
| The node is mapped to a **retired or revoked** device | moved (audit `Mesh Node Moved`) only to a device of the **same client and asset** whose asset link an **administrator** made (`match_reason` `approved_by_<user>`). A link the server made by matching a serial or MAC the device reported about itself is not enough (1.0.0-rc.38): that device is `needs_approval`. Any other device is `conflict`: a retired device's node is never handed to a stranger |

The same rules apply to the older `mesh_node_id` member of a check-in inventory.

**Volume (1.0.0-rc.38).** A device that reports a new random node id at every check-in changes its stored state every time but may cause at most `MeshAgentService::EVENTS_PER_DAY` (12) audit rows and webhook events per UTC day (installed, install failed, needs approval, conflict, differs, combined). The first refusal of the day is audited once (`Mesh Events Suppressed`); the state itself is always kept. The `rmm.mesh.node_conflict` event names the other device only when it belongs to the same client (`other_device_id` is `null` otherwise; the audit row, an administrator record, keeps the id).

### Troubleshooting

| You see | Likely cause |
|---|---|
| `the Mesh server certificate does not match the pinned hash` | wrong pin, or the certificate was renewed: read it again and save the new pin |
| `x509: certificate signed by unknown authority` | no pin and a self-signed certificate: pin it |
| `the Mesh server answered HTTP 404` | wrong group id (re-copy the address from MeshCentral's Add Agent), or the agent id for that platform does not exist on your Mesh version (see below) |
| `the Mesh server sent a web page instead of an installer` | the group id is wrong or the address is a login page |
| `no Mesh agent id is known for windows/arm64` (or another platform) | add the id under the Mesh settings (`mesh_agent_ids`) |
| `the Mesh installer exited with code N` | the Mesh installer failed; the last lines of its output are in the agent's `install.log` (Windows `%ProgramData%\RivetIT\Agent\install.log`, Linux `/var/lib/rivetit-agent/install.log`) |
| installed, but no node id | the agent could not be asked; see "unverified" below, set `mesh_node_id.txt` as a stop-gap |

### What is verified, and what is unverified: check these against YOUR Mesh version

**Verified (1.0.0-rc.15), against an owner's real MeshCentral:** the download address shape `https://<mesh>/meshagents?id=4&meshid=<64-character URL form>&installflags=0`. It answered HTTP 200 with a 3.5 MB Windows x64 PE named `meshagent64-<GroupName>.exe`, over a valid public (Let's Encrypt) certificate. That confirms agent id 4 = Windows x64, the path, `installflags=0`, and that `meshid` is the 64-character URL form (48 raw bytes), not hex. Nothing was run on a Windows host and no agent was installed from it.

**Still unverified**, written from the MeshCentral documentation and source as remembered, and tested only against mocks and fixtures. Before a fleet roll-out, try one machine of each operating system and confirm:

1. **The other agent ids**, from MeshCentral's `meshAgentsArchitectureNumbers` (My Server, Mesh Agents lists them): 3 Windows x86-32 service, 5 Linux x86-32, 6 Linux x86-64, 26 Linux ARM 64-bit (aarch64), and 36 for Windows ARM64, which is the **least certain**. (4, Windows x86-64, is verified.) A wrong id is corrected under the Mesh settings (`mesh_agent_ids`), from the server, without a new agent: it travels in the installer. `installflags` 0 = both interactive and background, 1 = background only, 2 = interactive only.
2. **The install arguments.** Windows `MeshAgent.exe -fullinstall` (corrected with `mesh_install_args`). Linux: fixed, as in MeshCentral's own script (see "Linux install" below); the `linux` entry of `mesh_install_args` is ignored.
3. **The uninstall arguments** used by `--remove-meshagent`: `-fulluninstall` on both.
4. **The node id.** That `-nodeid` prints the id (the code accepts a bare id or `node//<id>`, alone on a line, optionally after `NodeID:`), that it is the same id MeshCentral shows for the device, and whether a registry value or the `.msh` ever holds it (the standard `.msh` holds the server and group, not the node; the registry key `HKLM\SOFTWARE\Open Source\MeshAgent2` is a guess). The default locations are `%ProgramFiles%\Mesh Agent\MeshAgent.exe` and `/usr/local/mesh_services/meshagent/meshagent`.
5. **The Windows agent code** was cross-compiled and vetted, never run on a Windows host.

### Linux install (rc.27, after a real failure on 2026-10-20)

The first Linux routine downloaded `meshagents?id=6&meshid=...` and ran `./meshagent -install`, treating exit 0 as success. On a Debian-based Proxmox host the log said "the Mesh agent installer finished", the installer printed "MeshCentral agent: installed." and no Mesh agent existed. The Linux install now does exactly what MeshCentral's own script (`GET <mesh>/meshagents?script=1`) does, and then **checks the result instead of trusting the exit code**:

1. Download the binary from `<mesh>/meshagents?id=<agent id>` (6 for x86-64, 26 aarch64, 5 x86-32; **no** `meshid`) and the settings from `<mesh>/meshsettings?id=<device group id>`, both over https with the same pinning/CA rules, size caps and timeouts, into a private 0700 directory.
2. Detect the init system as the script does (1 systemd, 2 upstart, 3 init.d, 0 unknown) and add or replace `StartupType=<n>` in `meshagent.msh`.
3. Run `./meshagent -fullinstall --copy-msh=1` (timeout, output capped at 4 KiB, the group id masked).
4. **Verify**: `/usr/local/mesh_services/meshagent/meshagent` and `meshagent.msh` exist; with systemd, `meshagent.service` is registered and `systemctl is-active meshagent` becomes `active` within 30 s; without systemd, an init script exists and the installed binary is running. Only then is the result "installed". The node id is read afterwards as before.

Messages (job result, check-in Mesh state, `install.log`, and the last line `install-linux.sh` prints; the RivetIT install itself still exits 0):

| Message | Meaning and fix |
|---|---|
| `download of meshsettings returned HTTP 404: check the device group id` | the device group id is wrong or the group was deleted; fix it in the Mesh settings |
| `download of the Mesh agent (id N) returned HTTP <code>` | the agent id is not served by your Mesh server (check Mesh Agents in My Server; correct `mesh_agent_ids`) |
| `installer exited 0 but meshagent is missing from /usr/local/mesh_services/meshagent` | the Mesh installer did nothing; run it by hand from `install.log`'s output, look for a missing library or an unsupported init system |
| `installer exited 0 but no meshagent service was registered` | files are there but no systemd unit (or init script) was created |
| `service installed but not active: <state>` | the unit exists but is `failed`, `inactive` or stuck `activating`; run `journalctl -u meshagent` |
| `the Mesh installer exited with code N` | the installer failed; its last output is in `install.log` |

Not tested against a real MeshCentral server: the flow and the checks are exercised against a mock server and a stub `meshagent` (`internal/mesh/install_linuxflow_test.go`, `e2e/linux_container_scenario.sh`). Whether `meshsettings` accepts the 64-character URL form of the group id (the script passes whatever it is given) is confirmed only by MeshCentral's script, not by a run.

What was proven: the whole flow on Linux in a container against a mock Mesh server that serves a fake `meshagent` (download, pin, run, node id report, no-fail, uninstall behaviour); the pinning, size, redirect and error handling and the parsers with unit tests; the server rules with integration tests. See `endpoint-agent/e2e/run_linux_container_e2e.sh` and `endpoint-agent/internal/mesh`.

## Mesh node mapping: why a device is not mapped, bulk approval, verified auto-map (1.0.0-rc.67)

A device that has the MeshCentral agent reports which node it is. That is only what the device SAYS, so a report alone never creates a mapping: a new claim is `needs_approval` until an administrator maps it, or (opt-in, below) MeshCentral itself confirms it. MeshCentral does not separate clients: one server can hold every client's devices, so a wrong mapping would open another client's machine from this client's device page.

### The reason a device is not mapped

`RivetCore\Rmm\Mesh\MeshMapping` answers, for every linked device, exactly one of six states and a sentence a person can read:

| state | meaning |
|---|---|
| `not_installed` | the device has not reported a MeshCentral agent and has no node mapped |
| `installed_no_node_reported` | the agent is installed but the device has not said which node it is yet |
| `reported_needs_approval` | the device reported a node nobody approved, so nothing was mapped ("This device reported a Mesh node that has not been approved yet, so nothing was mapped. Check this node in MeshCentral, then map it.") |
| `conflict` | the reported node is held by, or also reported by, another device (named only when it is in the same client) |
| `kept_manual` | the device reported a different node than the one an administrator mapped by hand, which was kept |
| `mapped` | a node is mapped (by hand, by an approval, or verified against MeshCentral: `mapped_source` says which) |

Each item also carries `reported_node_id`, `mapped_node_id`, `can_approve`, and `verification` (the evidence of the last verified look, or null). The default device detail is NOT changed (the golden transcripts are frozen); a device page asks for one device with `GET endpoint_devices/{id}/mesh/mapping` (`TechnicianActions::meshMapping()`), and the fleet list is `GET endpoint_devices/mesh/mapping?state=&client_id=&q=&limit=&offset=` (`TechnicianActions::meshMappings()`): the caller's clients only, and another client's device is simply absent, exactly like a missing one. `counts` gives the number of devices per state for the filter chips.

### One approval for a device and its Mesh node

A device and the Mesh node it reported are ONE approval, in both directions. Only the device's OWN pending claim ever travels with the other approval, and only by a person (a user id above 0, never the system or an automation) who may map nodes of the device's client (`rmm.device.manage`, the right both actions need).

* **Device approved, node goes with it.** When a person approves a pending device (`TechnicianActions::resolvePending()` / `EnrollmentService::resolvePending()`) and the device's stored Mesh state is `needs_approval` (a node it reported itself), the node is mapped as a manual mapping by that person (`source` `manual`, `updated_by` the approver, audit row `Mesh Node Mapped` saying it was approved together with the device) and the state becomes `mapped`. The answer carries the additive `mesh_approved` (true or false) and `mesh_note`; the message says "Its Mesh node was approved with it." when it happened. If the approver may not map nodes, the device is approved and the node stays `needs_approval` (`mesh_approved` false, with a note).
* **Node approved, device goes with it.** `POST endpoint_devices/mesh/approve` (`approveMeshNodes()`) on a device that is still `pending_approval` maps its reported node and then approves the device through the same path as a normal approval (a new asset is created: `approved_by_<user>`, audit `Approved`). Only a device with nothing to choose (match reason `no_match`, no asset candidates) is approved this way; any other pending device (a possible asset, a reinstall, a retired asset) keeps waiting for the person to pick the asset and the node stays mapped. Each result row then carries `device_approved`, `mesh_approved` and `device_note` (additive). If the device half fails, the mapping stands and `Device Approval Failed` is audited.
* **Node reported later.** When the install was queued "after approval" (see above) by a device a person approved (`match_reason` `approved_by_<user>`, the plan queued, its job live) and the node is reported afterwards, the node is mapped at that report if it would otherwise be `needs_approval` and the approving user may still map nodes (audit `Mesh Node Mapped`, "without a second approval"). The plan maps ONE node, once, and only within 24 hours of the install being queued: the plan is then marked `mapped`, so a node an administrator removes later or a second claim waits for a person. The node is still only what the device says (the server cannot ask MeshCentral who owns it); "Verify against MeshCentral" is the check that proves it.
* **Never carried:** a `conflict` (the node belongs to another live device, or two devices report it), a node mapped by hand to a different node (`kept_manual`), a node already held by a retired device, a device linked by an automatic serial or MAC match, an approval by the system actor, and everything while MeshCentral is off. These keep the manual flow above. Either direction run twice changes nothing the second time; a failure of the second half never undoes the first and is returned as a warning (and audited).

### Bulk "approve and map"

`POST endpoint_devices/mesh/approve {"device_ids":[...]}` (`TechnicianActions::approveMeshNodes()`), 1 to 200 ids per call. For each device it maps THE NODE THE DEVICE REPORTED (stored in its Mesh agent state; a typed node id is rejected) through the same audited action as the single approval (`setMeshNode`, ability `rmm.device.manage` for that device's client). The answer lists `changed`, `skipped` (not waiting for approval, already mapped, a different node kept by hand) and `refused` (not found or not yours, not permitted, or a conflict). A conflict is re-checked at approval time and is never overridden or moved. Audit rows: `Mesh Node Approved` (per device), `Mesh Node Approval Refused`, `Mesh Nodes Bulk Approved` (the call).

### Verified auto-map (off by default)

Settings (administrators only, audited): `GET`/`PUT endpoint_devices/mesh/verify` with `mesh_verify_nodes` (default false), `mesh_service_account` (a MeshCentral account name, letters, digits, dot, underscore, hyphen) and `mesh_group_map` (client id => the MeshCentral device group of that client). They live in `endpoint_agent_mesh_settings.verify_json` (**migration `0052_rmm_mesh_verify`**, two nullable text columns; without it the feature stays off and says so).

When on, the housekeeping job (never a launch) makes ONE control connection per run (`MeshControlClient`: RFC 6455 over TLS to `/control.ashx?moreargs=1`, the same network policy and pinned addresses as the reachability probe, certificate verified, no redirects, 12 s overall deadline, 8 MiB per frame, 16 MiB per run, at most 20000 nodes), signs in with a login cookie minted for the service account from the stored login key (never put in the URL, never stored, never logged, fresh per connection), waits for `serverinfo` and for `userinfo` naming exactly that account, asks for `meshes` and `nodes`, and looks at at most 50 `reported_needs_approval` devices, none twice within 10 minutes. A device is mapped ONLY when all of these hold:

1. the node it reported exists on the Mesh server;
2. the node's name or host equals the device host name (case-insensitive) and exactly one node of that group does (a node whose `host` is an IP simply does not match by host);
3. the node is in the Mesh group configured for the device's client (the group is the KEY of the `nodes` answer: a node carries no `meshid`; groups are matched by id, never by name, because names are not unique); a client without an entry is never mapped, and a group configured for two clients is refused;
4. nobody else holds or claims the node (the same decision the check-in uses must still say `needs_approval`).

Otherwise the device stays `reported_needs_approval` and the reason is stored as evidence (`verification.code`: `no_group_configured`, `group_shared`, `node_missing`, `wrong_group`, `hostname_differs`, `hostname_not_unique`, `claimed`) for the administrator. A server that is unreachable, answers wrongly, closes the connection (`noauth`), signs in another account or is silent for the deadline maps nothing (`Mesh Verification Failed`, audited once a day). A mapped node has `source` `verified` and the audit row `Mesh Node Verified And Mapped` carries the reason.

What is verified: all of it against `tests/Support/MockMeshControl.php`, a fake control channel speaking the shapes MeshCentral 1.3.1 uses (as reported by the Console lane); the protocol facts come from a working client there. What was never run: any real MeshCentral from this code, a TLS control connection (the fake speaks plain TCP on loopback), a Mesh domain other than the default one, a server that pages `nodes` (`maxdeviceview`), and the housekeeping job against a production-sized fleet.

### Detecting an already installed MeshAgent (agent side)

The endpoint agent (`endpoint-agent/internal/mesh`) used to look only in the default install locations. It now also finds an agent through its Windows service (any service whose name contains "mesh": the registry `ImagePath`), the uninstall entry in the 64-bit and the 32-bit registry view, systemd units and SysV init scripts named like a Mesh agent (`ExecStart`), and Mesh-named directories under the program folders, `/usr/local` and `/opt` (renamed or portable copies); the node id is read from a `.msh` named after a renamed executable and from the `WOW6432Node` key in all three registry views. The wire shape is unchanged (the same `mesh_agent` member).

**What may be run, and what is only read (security).** The agent runs the Mesh agent with `-nodeid` as SYSTEM, so discovery must never widen what it runs. On Windows a discovered executable is run only when it lies below the Program Files roots AND passes the owner/DACL trust check of CORE-16 (`trust_windows.go`, `winacl`, taken from PR #124); an `ImagePath` or uninstall entry pointing anywhere else, and everything found under `ProgramData` or the drive root (writable by standard users), is NEVER executed: only an `.msh` next to it is read, and what it says is an untrusted claim (reported as `mesh_agent.node_id`, which the server turns into at most `reported_needs_approval`, never a mapping). Admin-only sources (the service configuration, the uninstall entry) are consulted first. On Linux the root-ownership check of `trust_unix.go` still runs before anything is executed. Verified on fixtures only (table-driven tests of the decision on Linux, `GOOS=windows go vet`), never on a real Windows or Linux machine. **Depends on PR #124** (`winacl` and `trust_windows.go`): the files this change adds are byte-identical copies, so whichever merges second has no conflict.

## What is built, what is verified, what remains

Built and tested on a scratch database (unit, integration with client-scoped principals for every new route, golden replay of the old agents unchanged): the job types and registry flags, `rmm.remote.manage`, the settings and switches, file transfer end to end on the server, the Mesh terminal and files views (the URL logic against the mock Mesh server), log ingest, retention and caps, search, rules and alerts, events, audit, read-model methods and the REST routes.

The Go agent: the Linux side is built and tested, and was proven end to end with the release-built agent under a real systemd against a PHP scratch server through a TLS proxy (`endpoint-agent/e2e/run_real_agent_proof.sh`, 39 checks: a unit really restarted, a process killed only on a name match, files transferred in both directions with matching SHA-256, a symlink to /etc/shadow refused by the agent, a journald line shipped and turned into an alert). Not covered by that proof: journald paging beyond one batch of 500 entries; the **Windows code is cross-compiled and vetted only, never executed on a Windows host**: the service manager (service control API), the process manager (toolhelp and process APIs), the Windows path policy and the event-log reader (`wevtutil` with a validated query) have not run on Windows.

Remaining, honestly: the edition pages (terminal and files buttons, service and process tables, a transfer list, the log viewer and rule editor), per-policy or per-client log sources (collection is configured once for the instance), regular expressions in log rules (deliberately not offered), live tailing, a real MeshCentral server to confirm the `viewmode` values 12 and 13 (only MeshCentral's URL scheme and the mock server were used), a Windows host for the Windows agent code, and macOS (Phase 7).
