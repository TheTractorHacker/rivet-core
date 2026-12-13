# RivetCore\Integration: extracting the API platform (issue #114)

Status: design plus slice 1 (pure, database-free classes). Slices 2 to 6 are not started.

## Goal
One implementation of the machine-API platform (integration clients, scoped tokens, legacy keys, idempotency) shared by RivetIT and RivetMSP.
RivetIT source: `src/Integration/*`, `includes/api_key_security.php`, `api/v1/index.php` auth section, `api/v1/oauth.php`, `admin/api_keys.php`.
Stays in RivetIT: `LmsApi`, `LmsAssigner`, `LmsApiException`, `DirectoryApi`, and RivetPanel's `api/v1/panel_*` device tokens.

## Rulings
- Ruling: scopes become an instance (`ScopeCatalog`) built from edition-supplied resources, denied routes, module map and route map, not a static class with a hardcoded list - the issue requires registrable scopes; static `ApiScopes::RESOURCES` cannot be per edition - cost if wrong: editions build the catalog once at boot.
- Ruling: Core ships NO edition resource list. RivetIT keeps its list in its own `ApiScopes` shim that constructs a `ScopeCatalog` - Core stays edition-neutral per CONTRIBUTING rule 1 - cost: each edition declares ~20 lines.
- Ruling: `LegacyKeyMode::fromSetting` falls back to the EDITION default for any unknown or empty stored value (RivetIT default `refuse`, RivetMSP default `accept`) - a typo must not flip a refuse edition to accept - cost: none.
- Ruling: slice 1 does not touch RivetIT. Its `ITFlow\Integration\*` keep working untouched; the shims come with slice 6 once the DB-backed parts exist - rewriting RivetIT now would be an unverifiable change to live auth.
- Ruling: `ApiResponse` (header()/exit/server-global) and `ServiceIdentity` (writes the `users` table) are NOT moved as-is: they violate Core's no-globals rule. They become interface-backed (`ResponseEmitter`, `ServiceUserProvider`) in slice 4.

## Slices
1. DONE (this commit): `ScopeCatalog`, `IpAllowList` (from `includes/api_key_security.php`), `LegacyKeyMode` (accept | accept_and_warn | refuse, decision matrix, consumer log line that cannot contain the key), `IdempotencyRequest` (key validation and request hash). Unit tests, including a parity test against RivetIT's `ApiScopes` when the sibling checkout exists.
2. Contracts: `IntegrationStore` over `DatabaseInterface` for the six tables (integration_clients, _client_departments, _client_secrets, integration_legacy_keys, integration_settings, integration_tokens) plus Core migration SQL helpers (editions own their db.sql / database_updates.php entries, per CONTRIBUTING). `TenantScope` port: RivetIT maps "department" = clients.client_id; RivetMSP maps it to its client table via an edition adapter; every query takes the scope, never a bare id.
3. `IntegrationAuth` split: token signing and verification (needs a key store and `ClockInterface`), secret hashing and rotation, `authenticate` with failure throttling behind a `ThrottleInterface` (RivetIT uses its logs-table guard, MSP can use Redis/DB).
4. `ApiResponse` and `ServiceIdentity` behind interfaces; correlation id from a request-context value, not a server global. `Idempotency` storage half over `DatabaseInterface`.
5. Legacy path for RivetMSP: allowed IPs, allow_delete, multi-client scope via `api_key_clients`, expiry warnings, per-call consumer log (key id, user agent, IP; never the key), `LegacyKeys::migrateRow` as an idempotent one-click convert that never alters `api_keys`.
6. Tenant-isolation tests (client scoped to A can never read B) against a scratch DB, legacy accept/refuse matrix against the router seam, no-secret-in-logs test; RivetIT `ITFlow\Integration` aliases/shims; adoption notes for each edition (MSP: DB migration + `admin/api_keys.php`; IT: replace `src/Integration`); rc tag (not pushed by the agent).

## Edition adoption after slice 1
Nothing is required yet: the new classes are additive and unused until slice 2+.
