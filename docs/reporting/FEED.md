# The reporting feed (read-only JSON / CSV over HTTPS)

For installs that will not open a database port to Power BI (or any BI tool), and for per-client isolation that row-level security cannot give: a token reaches **only the clients it was minted for**, and only the views it names. Phase 3 of [#91](https://github.com/TheTractorHacker/rivet-core/issues/91). The database account of [POWER_BI.md](POWER_BI.md) stays the first choice when you can open a port; the feed serves the **same views, the same columns** over HTTPS.

Machine-readable form: [openapi-feed.yaml](openapi-feed.yaml). Design and threats: [../design/reporting.md](../design/reporting.md) section 4.

## 1. What an edition adds

Core ships the service; the edition routes `GET /reporting/v1/{view}` to it and adds the admin page (phase 4):

| Class | Job |
|---|---|
| `RivetCore\Reporting\Feed\ReportingTokens` | create, rotate, revoke, list and authenticate tokens; records use |
| `RivetCore\Reporting\Feed\ReportingFeed` | `page($principal, $view, $query)`: the rows, scoped, paged |
| `RivetCore\Reporting\Feed\ReportingFeedApi` | the HTTP handler: TLS, method, rate limit, JSON / CSV, ETag |
| Migration `0059_reporting_feed_tokens` | tables `rmm_reporting_tokens`, `rmm_reporting_token_usage` ([`FeedSchema`](../../src/Reporting/Feed/FeedSchema.php); mirror them in `db.sql`) |

The handler is **off** until the edition passes an `enabled` closure that returns true (it answers 503 `module_disabled` otherwise), and it refuses plain HTTP (426) unless the edition says it is a loopback test. Wiring (the edition builds the neutral `RmmRequest` with endpoint `reporting_feed` and the view name as the first path segment, exactly as for the panel API):

<!-- skip: fragment of an edition-side example, needs a configured edition -->
```php
$tokens = new ReportingTokens($database, $clock, $auditService);
$feed   = new ReportingFeed($database, $clock, $postgresConnectionOrNull, ReportingFeed::mariadbTimeout(30));
$api    = new ReportingFeedApi($tokens, $feed, $rateLimit /* fn(bucket, limit, window): bool */, fn () => $settings->bool('reporting_feed'));
$response = $api->handle($request);   // the edition sends it
```

## 2. Tokens

`rvrt_<12 hex>_<64 hex>`: a selector (the lookup key) and a 256-bit secret. **Only the SHA-256 of the secret is stored**; the full token is returned once by `create()` / `rotate()` and cannot be read back. Comparison is constant time, and an unknown selector, a wrong secret and a malformed header are the same `401 invalid_token`.

| Property | Rule |
|---|---|
| Expiry | required, at most 365 days |
| Clients | a list of client ids, or `null` for every client (only if the creator may see every client) |
| Views | a list of view names, or `null` for every view the clients allow |
| Narrower than its creator | `create(..., creatorClients: [...])`: a technician scoped to some clients cannot mint a token for others; `null` for the creator means all clients. A wider scope throws `InvalidArgumentException` |
| `rpt_audit_events` | no `client_id`, so it is **never** given to a client-scoped token, whatever the request or a hand-edited row says |
| Rate | `rate_per_min` per token (default 60, at most 600), plus 20 failed authentications per address per minute |
| Rotate | new secret, same scope, same expiry; the old secret stops working at once |
| Audit | `reporting.token.created / rotated / revoked` with the label, scope and expiry (never the secret); `reporting.feed.read` once per token and hour (first read), the counts are in `rmm_reporting_token_usage` (requests and rows per token and hour) |

## 3. Reading

```
GET /reporting/v1/rpt_devices?limit=1000
Authorization: Bearer rvrt_...
```

| Parameter | Meaning |
|---|---|
| `limit` | 1 to 10 000 rows (default 1000) |
| `cursor` | the `next_cursor` of the previous page (keyset paging on the view's unique key, never `OFFSET`: rows inserted during a refresh are not skipped or repeated) |
| `client_id` | one id or a comma list; must lie inside the token's clients, else `403 forbidden` (the request can narrow a token, never widen it) |
| `device_id` | one id or a comma list (views that have the column) |
| `from`, `to` | UTC date or date-time, `from <= time column < to`; the time column per view is in the discovery answer (`time_column`) |

Anything else is `422 invalid`; there is no SQL, ordering or column parameter. The columns are exactly those of the view in [DATA_DICTIONARY.md](DATA_DICTIONARY.md) (`GET /reporting/v1/` lists the views the token may read, with their columns and types).

* **Hot views** (health, check results, patch and software history, change events) take at most **31 days per request**; with no `from` / `to` you get the last 31 days. Page over a longer range with several windows.
* **Snapshot views** (devices, alerts, compliance, inventory ...) are the current state; `from` / `to` filter on their time column where they have one (`422` where they have none).
* **JSON** (default): `{"view","columns","rows","next_cursor","row_count","server_time"}`. **CSV** (`Accept: text/csv`): a header row, then rows; the cursor is the `X-Next-Cursor` header. Text cells that begin with `=`, `+`, `-`, `@`, tab or CR get a leading `'` so a spreadsheet does not run them.
* `ETag` on every page; `If-None-Match` gets `304`.
* Datetimes are UTC (`2026-12-01 08:00:00`), flags are 0/1, durations in seconds, exactly as in the views.

Errors are `{"error","code","server_time"}`: `invalid_token`, `revoked`, `expired` (401), `forbidden` (403), `not_found` (404), `method_not_allowed` (405), `invalid`, `scope_too_large` (422), `rate_limited` (429, `Retry-After`), `tls_required` (426), `store_unavailable` (503, `Retry-After`; the driver's message is logged without values, never returned), `module_disabled` (503), `internal` (500).

## 4. The PostgreSQL store

**Status: the PostgreSQL path is unverified.** It has only been run against a fake connection over MariaDB; quoting, `timestamptz` formatting, the `::bigint` columns and the id-list binding on a real PostgreSQL 18 have not been exercised. Treat it as untested until the real-PostgreSQL run in the issue is done.

When the RMM data store is PostgreSQL, pass its connection as the third argument and the hot views are read from it. Three PostgreSQL views have no `client_id` (see [../design/reporting.md](../design/reporting.md) 3.2): health (keyed by `asset_id`), check results and software changes (keyed by `device_id`). For a client-scoped token the service resolves that client's device or asset ids from `rpt_devices` in the control database and filters by them, **up to 5 000 ids**; a client with more gets `422 scope_too_large` (fail closed) until `client_id` is denormalised into those tables. A request for a `device_id` or `client_id` on a view that has no such column (for example `client_id` on `rpt_audit_events`) is `422`. Tokens for every client are not limited.

**Edition requirements.** (1) The failed-auth budget is keyed on the address the edition passes to the handler; supply a proxy-safe client address (the real peer or a trusted `X-Forwarded-For` hop), or every client behind the proxy shares one bucket and one attacker can lock out all token holders. (2) The rate limiter and the statement timeout are closures the edition wires; Core does not enforce either. An edition that omits `ReportingFeed::mariadbTimeout()` (or the PostgreSQL equivalent) has unbounded queries of up to 10 001 rows.

Limits per request: the row cap and window above, `ReportingFeed::mariadbTimeout()` (MariaDB `max_statement_time`; MySQL has no such per-statement syntax: use the server's `max_execution_time`), the rate limit, and the response is built from at most 10 001 fetched rows.

## 5. Power BI

Samples: [samples/power-query/feed/](samples/power-query/feed/). Power BI reads the feed with `Web.Contents`; for the **Power BI service** (scheduled refresh) the URL must be static: keep the base URL fixed and put the view in `RelativePath` and the filters in `Query`, as the sample does, or the dataset is flagged "dynamic data source" and will not refresh. Send the token in an `Authorization` header (a parameter marked as a secret is not enough on its own: avoid putting it in the query string, which is logged by proxies). **Not verified in Power BI Desktop or the service**: the M text is structure-checked only, like the database samples.

## 6. Verification

`tests/Integration/Reporting/ReportingFeedTest.php`, on a real MariaDB: the tenant matrix over **every** client-scoped view (a client 7 token gets exactly client 7's rows; a forged `client_id` is 403; the other client's devices are unreachable through `device_id`), the frozen columns, the planted secret marker never appearing, paging with rows inserted meanwhile and over a composite key, the 31-day window, hostile names and parameters, expired / revoked / rotated tokens, a creator's narrower scope, the audit view never reaching a client token, CSV and ETag, the rate limits, usage and audit rows without the secret, and the PostgreSQL scoping path (simulated over the same database: **not run against PostgreSQL 18**).
