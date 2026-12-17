# Security module: setup and first test (RivetCore rc.87)

For administrators testing the Security module on a RivetIT or RivetMSP beta. Everything here is **off by default**. With the switches off nothing changes. Verified on fakes and scratch databases only: no real Wazuh manager, ClamAV install or agent was used in the build, so treat your first connection as the real test and report anything that does not behave as written.

## 1. Turn it on (administrator)

Open the edition's Security module switches (RivetMSP: Administration > Endpoint agent > **Security module** tab) and enable, in this order:

1. **Security configuration** (the parent switch; nothing else works while it is off).
2. **Security providers** (needed by Wazuh and ClamAV).
3. **Wazuh** and/or **ClamAV**.
4. **Configuration management** (optional; adds the Configuration entry in Administration).

A sub-switch is refused while its parent is off. Turning a switch off hides its pages and stops its scheduled work; stored data stays.

## 2. Connect Wazuh (Administration > Endpoint agent > Security module > Security connections)

Requirements: an existing **Wazuh 5.x** deployment (4.x is reported as down; a version newer than the tested 5.0.0 shows degraded). Rivet is an admin and reporting layer over it: it does not copy the Wazuh index.

Connection settings live in Administration (admins only). **Security > Wazuh** is a read-only status page that links there. Set the connection once for the whole company (a super admin only: pick the company-wide scope; it serves every client that has no connection of its own) or per client with the client selector (a client's own connection overrides the company-wide one). Fill in:

| Field | What to enter |
|---|---|
| Manager URL | `https://host:55000` (HTTPS only; plain http is refused) |
| API user / password | a Wazuh API user (the password is stored sealed and is write-only: it is never shown again) |
| Indexer URL, user, password | `https://host:9200` and its basic-auth user, for vulnerability, SCA and FIM summaries (optional) |
| Dashboard URL | the Wazuh dashboard, used for deep links from findings |
| CA certificate (PEM) | only if the manager uses a private CA; TLS verification cannot be turned off |
| Allowed networks | internal managers need their network listed here; **only a super admin can change it** (loopback, link-local and cloud-metadata addresses are never allowed) |

Then press **Test connection** (and **Remove connection** to delete it). Expected: healthy with the manager version. Next, **Managed agents**: **Link agents to computers** matches Wazuh agents to existing computers by host name (unmatched agents are listed, never created as new computers). Group create/assign needs the administrator-level `wazuh.manager.edit` ability.

Not yet confirmed against a real 5.x manager: the exact Wazuh API role the user needs (a 403 shows "the API user is not allowed"), the Indexer query shape, and the dashboard link pattern.

## 3. ClamAV (Security > ClamAV and Quarantine)

ClamAV stays a separate program on each computer (it is GPL); Rivet only runs `clamscan`, `clamdscan` and `freshclam` through the agent. Install ClamAV and freshclam on the endpoint first. Then:

- **Check now** reads the installed version, signature date and service state (Down when not installed, Degraded when a service is not running or signatures are older than 3 days).
- **Scan** runs an on-demand scan on absolute paths (never deletes or moves files by itself).
- **Quarantine** moves a file into a root-only folder with a hash; **Restore** puts it back only to the original path and never overwrites.
- Linux real-time blocking is not part of this release. **This is not an EDR** and must not be described as one.
- Windows: installation and version only; scans and quarantine are untested there.

## 4. Configuration management (Administration > Configuration)

Profiles (a provider config such as `clamd.conf`) go draft, validate, publish (an immutable revision), approve, deploy (test computers first, then promote), verify, with rollback. The agent applies the file atomically, restarts the service from a fixed list, checks the result and rolls back on failure. Drift (the file changed outside Rivet) is reported, never silently overwritten.

**Approval rule:** a super admin's change needs no second approval. A technician's change needs approval by a super admin or a manager. Nobody can approve their own change. Which roles need or may give approval is configurable.

Only the ClamAV files `clamd.conf` and `freshclam.conf` can be deployed in this release; Wazuh agent files are not touched.

## 5. What to check on your first run

1. Switches on, Security appears in the menu; off again, it disappears.
2. Wazuh: Test connection, link agents, see findings on the Security overview.
3. ClamAV: Check now on one computer, run a small scan, quarantine and restore a harmless test file (EICAR test string).
4. Configuration: publish a draft as a technician, approve as a manager, deploy to one test computer, confirm the file and the service, then try a rollback.
5. Report: anything that differs from this guide, any message that exposes a secret (none should), and anything that crosses a client boundary (none should).

## Reference

Route specification: `docs/modules/security-api.md`. Provider details: `docs/modules/wazuh.md`, `docs/modules/clamav.md`, `docs/modules/config-management.md`, `docs/modules/security-dashboard.md`.
