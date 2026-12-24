# Modules

One page per module: what it owns (tables), the contracts an edition implements, key classes with runnable examples,
configuration, how it fails, security notes, which edition features use it, and links. For wiring a new edition see
[../adapters.md](../adapters.md) and [../quickstart.md](../quickstart.md); for the compatibility rules see
[ADR-004](../architecture/ADR-004-versioning-and-compatibility.md).

| Module | Page | Namespace | Owns tables | You supply | Fails how |
|---|---|---|---|---|---|
| Audit | [audit.md](audit.md) | `RivetCore\Audit` | `audit_events` | request context | Errors are thrown to the caller; wrap in try/catch if auditing must never block (editions do), but let `TransactionLostException` pass. The `afterLog` fan-out can never fail the write. |
| Redis, health | [redis.md](redis.md) | `RivetCore\Redis`, `Health` | none | Redis client provider | Fails open: locks report "held" (degraded), rate limits allow, readiness reports Redis but never fails on it |
| Cron | [cron.md](cron.md) | `RivetCore\Cron` | none | job catalog | Refuses unknown or non-allowlisted scripts and unsafe state directories |
| Jobs | [jobs.md](jobs.md) | `RivetCore\Jobs` | `integration_jobs` | job handlers | Retries with backoff, then dead-letter; `PermanentJobFailure` skips retries; unknown types dead-letter |
| Webhooks | [webhooks.md](webhooks.md) | `RivetCore\Webhooks` | `webhook_deliveries` | subscriptions | Never throws from delivery; every attempt is recorded; the caller decides retries (through Jobs). See also [../webhooks.md](../webhooks.md) and [../webhook-platforms.md](../webhook-platforms.md) |
| Automation | [automation.md](automation.md) | `RivetCore\Automation` | `automation_rules` | action handlers | A failing action is recorded and does not stop other rules |
| ITSM | [itsm.md](itsm.md) | `RivetCore\ITSM` | `problems`, `changes` | ticket link | Invalid status transitions and bad input throw `InvalidArgumentException` |
| Workflow | [workflow.md](workflow.md) | `RivetCore\Workflow` | `workflow_*` (4) | subject records | `startRun()` is atomic and throws for an unknown template; task moves are not validated (see the page) |
| Compliance | [compliance.md](compliance.md) | `RivetCore\Compliance` | `compliance_*` | checks, attestation provider | A check that throws is recorded as an error and scores 0; stores throw `InvalidArgumentException` for bad input |
| Retention | [retention.md](retention.md) | `RivetCore\Retention` | none | policy values | A horizon below 1 keeps everything for that table; floors apply only when a compliance profile is passed |
| MCP | [mcp.md](mcp.md) | `RivetCore\Mcp` | `mcp_unlinked_identities` | agent directory, SDK glue, tool queries | Unlinked identities are recorded and denied |
| Inbound monitoring | [inbound-monitoring.md](inbound-monitoring.md) | `RivetCore\Monitoring\Inbound` | none (edition owns the incident table) | ticket gateway, incident store, monitor-to-client map | Fail closed on an empty secret (401); bad bodies are typed rejections (400/413); an edition exception is 500 with state unchanged |
| KB converters | [kb.md](kb.md) | `RivetCore\KB` | none | uploaded file | Throws `DocxConversionException` / `PdfConversionException` on bad or oversized input |
| Knowledge | [knowledge.md](knowledge.md) | `RivetCore\Knowledge` | none | credential lookup / reveal control | Renders a placeholder when the credential is not visible |
| Ui | [ui.md](ui.md) | `RivetCore\Ui` | none | the picker and filter UI | `IconCatalog::normalize()` falls back to the default; `DateRange` falls back to all time for bad input |
| RMM (endpoint agent) | [rmm.md](rmm.md) | `RivetCore\Rmm` | `endpoint_agent_*` (10) | tenancy, assets, bridge, secret box, access policy (+ optional sink, audit, module state) | Off by default; device endpoints answer `{error, code}` (503 `module_disabled` when off); technician and admin operations return an `ActionResult`; a refusal never throws |
| Crypto | [crypto.md](crypto.md) | `RivetCore\Crypto` | none | key file path, rewrap source | Fails closed: no key means `KeyUnavailable`, never cleartext; unreadable data is `DecryptionFailed`, never `''` |
| Documents | [documents.md](documents.md) | `RivetCore\Documents` | `doc_templates`, `doc_template_versions` | context provider (client, site, asset, project, quote data) | Bad input throws `InvalidArgumentException`/`MergeException`; illegal version moves throw `VersionStateException` and change nothing; unresolved values are reported, not blanked silently |
| To-do | [todo.md](todo.md) | `RivetCore\Todo` | `todo_items` | nothing new (optional zone, settings, access policy) | Bad input throws `InvalidArgumentException`; someone else's or a missing item is `TodoNotFound`; over 2000 open items is `TodoLimitReached`; off is `TodoDisabled` |
| Security (foundation) | [security.md](security.md) | `RivetCore\Security` | `security_integration`, `security_finding`, `security_device_state` | access policy, secret envelope, a provider per tool | Bad input throws `InvalidArgumentException`; a refused ability is `AccessDenied`; all switches default off |
| Wazuh | [wazuh.md](wazuh.md) | `RivetCore\Security\Wazuh` | none (uses `security_integration`) | device directory, connection resolver, HTTP transport | Never throws for an unreachable manager (health `down`); `WazuhException` for failed calls; a refused ability is `AccessDenied`; off unless the `wazuh` switch is on |
| Configuration management | [config-management.md](config-management.md) | `RivetCore\Security\Config` | `security_config_profile`, `_revision`, `_approval`, `_deployment`, `_deployment_device`, `_applied`, `_drift`, `_setting` | access policy, device scope closure, a provider per tool | Bad input `InvalidArgumentException`; refused ability `AccessDenied`; broken rule `LogicException`; switch off `ConfigDisabled` |
| ClamAV provider | [clamav.md](clamav.md) | `RivetCore\Security\ClamAv` | `clamav_job`, `clamav_quarantine`, `clamav_schedule` | Security foundation, job registry opt-in, agent `internal/clamav` | Bad input throws `InvalidArgumentException`; a refused request is `['ok' => false, 'code']`; the `clamav` switch defaults off |
| Security dashboard and alerting | [security-dashboard.md](security-dashboard.md) | `RivetCore\Security` (`SecurityOverviewService`, `SecurityAlerter`), `Rmm\Http\SecurityApi` | `security_provider_health`, `security_alert_state` | RMM alert bridge, event bus, access policy | The overview reads stored data only; a bridge failure is retried on the next pass; routes are 404 while `security_config` is off |
| Security wiring and REST API | [security-api.md](security-api.md) | `Rmm\Http\SecurityIntegrationApi`, `SecurityConfigApi`, `SecurityHttp`; `Security\SecurityScheduler`, `SecurityRoleResolver`, `Wazuh\SqlWazuhDeviceDirectory`, `Wazuh\WazuhScheduledSync` | `security_wazuh_link`, `security_job_run` | access policy (`security.*`, `config.*`), secret envelope, role resolver | Every route is 404 while its switch is off; secrets are write-only; an id of another client is a 404; the approval rule is enforced by the services |
| Migration | [migration.md](migration.md) | `RivetCore\Migration` | `rivet_core_migrations` | an updater that calls the runner | Concurrent runs take turns; a runner that waits too long throws; there is no `down()` |
| Navigation | [navigation.md](navigation.md) | `RivetCore\Navigation` | none | module switches, ability and gate callables | Pure data; a missing switch or ability hides the entry, never throws |

## Page template

Every page has the same sections: Overview, Contracts an edition must implement, Key classes, Configuration, How it fails, Security
notes, Used by (RivetIT and RivetMSP), Links.

## Related

[Upgrading](../../UPGRADING.md) | [Edition checklist](../EDITION_CHECKLIST.md) | [Performance](../PERFORMANCE.md) |
[1.0.0 release gate](../RELEASE_GATE.md) | [API surface](../api-surface.md) | [Decisions](../architecture/)
