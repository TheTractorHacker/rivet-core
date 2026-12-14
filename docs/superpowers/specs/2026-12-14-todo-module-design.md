# Personal to-do module: design

Status: proposed (2026-12-14), for the maintainer's review. No code is part of this change.
Scope approved by the maintainer: approach A (a Core module used by both editions). Target: a minor release after `v1.0.0-rc.82`.

## 1. Intent

Technicians keep their own work list in sticky notes, chat-to-self messages and the inbox. It is private work: "call back Alice after lunch", "check the
backup on the Smith server Friday", "turn that hallway request into a ticket". RivetIT and RivetMSP have tickets for work the customer sees and tasks
for work the team shares (the Workflow module); neither has a place for a technician's own list.

This module is a small, private, per-user to-do list: lists, a built-in "My Day" view, items with due date, priority and notes, subtasks, simple
repeating, optional links to the things a technician already works with, and a one-step "convert to ticket". It exists in both editions with the same
behaviour, and a mobile endpoint (`api/v1/todos`) follows so the Android app can use it.

## 2. Goals

1. A technician can create, order, complete and delete personal items, grouped into lists they own, with a built-in My Day view.
2. An item has: title, notes, due date, priority, a done checkbox, subtasks (one level), an optional repeat rule (daily, weekly, monthly).
3. An item can link to a ticket, client, asset or project; the link is an optional pointer, never a copy of the record's data.
4. "Convert to ticket" creates a ticket in the edition from an item and keeps the item linked to it.
5. **Only the owner can see or change an item. Administrators included.** There is no sharing, no delegation and no "view all" path in the API.
6. One implementation of the rules (validation, repeat maths, ownership, views) in Core; each edition writes thin adapters.
7. The same service backs the web UI of both editions and the mobile endpoint, so they cannot drift (the pattern `Rmm\Technician\ActionResult` already uses).

## 3. Non-goals (slice 1 and the next two slices)

- Reminders and notifications of any kind (push, email, browser). Due dates are data and a sort key only.
- Kanban boards, Gantt charts, calendar views, time tracking, estimates.
- Sharing, assigning to another user, comments, activity feeds.
- Client portal contacts and RivetPanel users. The module is for technician accounts only.
- Attachments, rich-text notes (notes are plain text), tags, custom fields.
- Import from other tools; a webhook event catalogue; MCP tools.

## 4. Anti-goals (things we must not become)

- **Not a second ticket system.** No status workflow, no SLA, no assignee, no billing. If an item needs those, it becomes a ticket.
- **Not a team task manager.** A shared task is a Workflow task or a ticket. Nothing in the data model leaves room for a second user to read an item,
  so nobody can later "just add an admin override" without a schema change and a review.
- **Not a surveillance surface.** Reporting, audit, search, MCP, webhooks, exports and backups-as-reports must not expose item text (section 9).
- **Not a reminder engine.** No scheduler, no job type, no worker in slice 1. Repeating is computed when an item is completed.

## 5. Constraints

- Core is a library: no edition code, no `$_SESSION`, no superglobals, no edition functions (ADR-002, `docs/PUBLIC-API.md`). The edition owns `users`, `tickets`, `clients`, `assets`; Core reaches them through contracts.
- ADR-004: the API is additive in a 1.x minor. A new capability on an existing interface becomes a new companion interface. New `@api` types must be tagged, and `tests/api-surface.json` and `docs/api-surface.md` regenerated.
- Migrations are additive and idempotent, `CREATE TABLE IF NOT EXISTS`, no `down()` (`Migration\MigrationInterface`). Core migrations touch Core-owned tables only.
- A new module is **off by default** in an edition (`docs/EDITION_CHECKLIST.md` step 5). Each edition adds its own switch.
- ADR-003: Core tables carry no tenant column; tenant scoping is the edition's concern through the policy. Here the isolation key is the owner user id.
- Both editions must be able to ship it without changing the behaviour of existing roles (Admin and Technician role definitions do not change).
- Edition DB version steps and `db.sql` mirroring follow the edition release procedure (collation, row-size and fresh-vs-upgraded traps). Use `utf8mb4` with the explicit collation the other Core tables use.
- PHP and MySQL/MariaDB floor as in ADR-004 and ADR-008; no feature that needs a newer database.

## 6. Approaches considered

### A. A Core module used by both editions (chosen)

New namespace `RivetCore\Todo` with a store, a service, view and repeat logic, one migration and two edition adapters. Same pattern as ITSM, Workflow and
the Documents module in progress (#168).

- For: one set of rules and tests; the privacy rule is enforced and tested once, in the place both editions share; the mobile endpoint is one class
  that each edition routes to, as RMM does with `DeviceApi`; the conformance kit (`RivetCore\Testing`) lets each edition prove its adapters.
- Against: an edition cannot change the behaviour without a Core release; a Core API addition is a semver event; two adapters to write.

### B. Duplicate per edition (rejected)

Each edition builds its own `todo_*` tables, pages and API (the way the Printers and Network Drives modules were cloned from the Networks/Assets pattern; that pattern is
documented in the edition repositories, not in Core).

- Rejected because the module has real rules that must be identical and security-critical (owner isolation including admins, repeat maths, one-level
  subtasks, idempotent convert). Two copies means two test suites and two chances to leave a cross-user read in one of them. The mobile app would
  need two behaviours behind one endpoint name. Core exists to hold exactly this kind of shared logic (RMM, Documents, Reporting went that way).
- Cloning is the right tool for a module that is mostly pages over edition tables (Printers). This one is mostly rules over its own tables.

### C. Extend Workflow tasks with a "private" flag (rejected)

Workflow tasks are team tasks tied to a run. A private flag would put personal rows beside shared ones in the same tables and queries, so every existing
Workflow query becomes a privacy risk. Separate tables are cheaper to reason about and to test.

## 7. Data model

Two decisions: (1) every row carries `owner_user_id` and every query filters on it; (2) the tables hold no tenant data, only pointers.

Next free migration number: **0063**. Verified 2026-12-14: `origin/main` ends at `0061_reporting_feed_tokens`; open PR #168 (Documents phase 1) adds
`0062_document_templates`; there is a historical gap at `0045`, which stays (ids are never reused or renumbered). If #168 changes number or another
migration lands first, renumber this one when slice 1 is implemented; the runner orders by id, so only the id and the class name change. Id:
`0063_todo_module`, class `RivetCore\Todo\Migration\Migration0063TodoModule` (`@internal`), DDL spelled once in `RivetCore\Todo\TodoSchema` (`@api`, like `Reporting\Feed\FeedSchema`) so an edition's `db.sql` can mirror it.

### `todo_lists`

| Column | Type | Notes |
|---|---|---|
| `list_id` | int(11) PK AI | |
| `owner_user_id` | int(11) NOT NULL | the edition's users id; no foreign key (Core does not own `users`, ADR-002) |
| `name` | varchar(100) NOT NULL | unique per owner among live lists |
| `sort_order` | int(11) NOT NULL DEFAULT 0 | |
| `archived_at` | datetime NULL | |
| `created_at`, `updated_at` | datetime | |

Keys: `(owner_user_id, archived_at, sort_order)`, unique `(owner_user_id, name)`.
Built-in views (My Day, Overdue, Upcoming, All) are computed, not rows. A default list named "Tasks" is created lazily on first use, not by the migration (no per-user seeding).

### `todo_items`

| Column | Type | Notes |
|---|---|---|
| `item_id` | bigint(20) PK AI | |
| `owner_user_id` | int(11) NOT NULL | denormalised on purpose; every key starts with it |
| `list_id` | int(11) NOT NULL | list must have the same owner (service-enforced, tested) |
| `parent_item_id` | bigint(20) NULL | one level only: the parent must itself have `parent_item_id` NULL, and the same owner and list |
| `title` | varchar(255) NOT NULL | |
| `notes` | text NULL | plain text, capped at 20000 characters by the service |
| `priority` | tinyint NOT NULL DEFAULT 0 | 0 none, 1 low, 2 medium, 3 high |
| `due_date` | date NULL | a calendar date, no time of day in slice 1 (no reminders, so no need) |
| `my_day_date` | date NULL | the day the owner pinned it to My Day; it falls out of My Day the next day |
| `is_done` | tinyint(1) NOT NULL DEFAULT 0 | |
| `completed_at` | datetime NULL | |
| `repeat_freq` | varchar(8) NULL | `daily`, `weekly`, `monthly`, or NULL |
| `repeat_interval` | smallint NOT NULL DEFAULT 1 | every N days/weeks/months, 1 to 99 |
| `repeat_weekdays` | tinyint unsigned NULL | bit mask Mon=1 .. Sun=64, weekly only |
| `repeat_month_day` | tinyint unsigned NULL | 1 to 31, monthly only; 29 to 31 clamp to the last day of a short month |
| `converted_ticket_id` | int(11) NULL | set by "convert to ticket"; also the idempotency marker |
| `convert_token` | char(32) NULL | in-flight conversion reservation (section 8.4) |
| `convert_started_at` | datetime NULL | |
| `client_uuid` | char(36) NULL | mobile offline-create idempotency key, unique per owner |
| `sort_order` | int(11) NOT NULL DEFAULT 0 | |
| `created_at`, `updated_at` | datetime | `updated_at` is the mobile sync cursor |
| `deleted_at` | datetime NULL | soft delete so mobile sync can send tombstones; purge is a later Retention concern |

Keys: `(owner_user_id, list_id, is_done, sort_order)`, `(owner_user_id, due_date)`, `(owner_user_id, my_day_date)`, `(owner_user_id, updated_at)`,
unique `(owner_user_id, client_uuid)`, `(parent_item_id)`.

### `todo_item_links`

| Column | Type | Notes |
|---|---|---|
| `link_id` | bigint(20) PK AI | |
| `item_id` | bigint(20) NOT NULL | |
| `owner_user_id` | int(11) NOT NULL | repeated so the isolation filter is always one index prefix |
| `link_type` | varchar(16) NOT NULL | `ticket`, `client`, `asset`, `project`; the vocabulary is a public constant list |
| `link_id_value` | bigint(20) NOT NULL | the edition's record id |
| `created_at` | datetime | |

Unique `(item_id, link_type)`: at most one link of each type per item (a ticket-linked item can also carry its client). No label, name or URL is stored: the
display name is resolved at read time through the edition (section 8.3), so a renamed or deleted record is never stale and a record the owner lost
access to is never leaked through a cached label.

The repeat rule is columns on the item, not a rules table: three fields describe all of slice 1, and a template-per-occurrence design costs a join on every My Day read.

## 8. Core API

Namespace `RivetCore\Todo`. All service methods take the **owner user id as the first argument**, supplied by the edition from its authenticated
session or token and never from request input. Methods return the existing `ActionResult` shape, or a new `Todo\TodoResult` of the same form
(`ok`, `http`, `code`, `message`, `data`) if reusing a type from `Rmm\Technician` is judged a bad dependency (open question 6). A refusal never throws; `ActionResult`-style codes: `invalid`, `not_found`, `forbidden`, `conflict`, `module_disabled`.
"Not yours" and "does not exist" both return `404 not_found` so item ids cannot be probed.

### 8.1 Services (all `@api`, final)

- `TodoService`: lists (`createList`, `renameList`, `reorderLists`, `archiveList`), items (`createItem`, `updateItem`, `deleteItem`, `moveItem`, `reorder`),
  checkbox (`complete`, `reopen`), subtasks (`addSubtask`; completing a parent completes its open subtasks, open question 4), pinning (`pinToMyDay`, `unpin`), links
  (`setLink`, `clearLink`), `convertToTicket`. Constructor: `DatabaseInterface`, `ClockInterface`, the owner directory, the optional link resolver and ticket converter, optional `AccessPolicyInterface`, optional audit callable.
- `TodoViews`: `myDay(ownerId)`, `overdue`, `upcoming(days)`, `list(listId, includeDone)`, `all(cursor)`, `since(timestamp)` for mobile sync. Views are SQL over the owner's rows; "today" is the owner's local date.
- `RepeatRule` (value object, validates) and `RepeatCalculator::next(RepeatRule, DateTimeImmutable $due, DateTimeImmutable $today): DateTimeImmutable`. Pure functions, no database, fully unit-testable.
- `TodoSchema` (DDL), `TodoLimits` (constants: max items per owner 5000, max lists 100, title/notes sizes, page size 100).
- `Http\TodoApi` (slice 3): the framework-neutral handler behind `api/v1/todos`, section 12.

### 8.2 Behaviour that must be specified exactly

- **Completing a repeating item** does two things in one transaction: marks it done, then inserts the next occurrence (a new row, subtasks copied unchecked, links copied). Next due = the first date strictly after `max(previous due, today)` that fits the rule, anchored on the due date, so completing three weeks late does not create three overdue copies. A repeating item must have a due date (validation `invalid`). Reopening a completed repeating item does not delete the spawned occurrence.
- **Today** is computed from `ClockInterface` and the owner's timezone from the owner directory. Core never reads the server timezone.
- **My Day** = open items where `my_day_date = today` or `due_date <= today` (overdue and due today), top-level only, with their subtasks nested.
- **Ordering** within a list: `sort_order`, then `item_id`. `reorder` accepts a full id list for one list and rejects any id that is not the owner's.
- **Limits** are checked in the service (and never trusted from the client): counts per owner, lengths, depth, priority range, past due dates allowed.

### 8.3 Edition contracts (all `@api` interfaces, all in `RivetCore\Todo\Contracts`)

Companion-interface style per ADR-004; none is added to an existing interface.

1. `TodoOwnerDirectoryInterface`
   - `isEligible(int $userId): bool` true only for an active staff (technician or admin) account; false for client-portal contacts, RivetPanel principals, disabled and module-only logins.
   - `timezone(int $userId): string` an IANA name; Core falls back to UTC for an invalid value and records nothing sensitive.
2. `TodoLinkResolverInterface` (optional; without it links are disabled and `setLink` returns `invalid`)
   - `supportedTypes(): list<string>` subset of `ticket`, `client`, `asset`, `project`.
   - `canLink(int $userId, string $type, int $id): bool` the user may see that record now (MSP: client access, RivetIT: module role).
   - `describe(int $userId, string $type, list<int> $ids): array<int,array{label:string,url:?string}>` only the ids the user may see; others are omitted and Core shows "unavailable". Called at read time for every rendered item, in one batch per type.
3. `TodoTicketConverterInterface` (optional; without it `convertToTicket` returns `invalid`)
   - `createTicket(int $userId, TodoTicketDraft $draft): int` creates the ticket and returns its id, or throws having created nothing. The draft holds subject (the title), body (notes, plus subtask titles as a list), priority mapped by the edition, and the client and asset ids from the item's links. The adapter, not Core, applies the edition's ticket rules (required client in MSP, default category, creator = the user, "ticket create" permission).
   - Same atomicity rule as `Panel\Contracts\PanelTicketGatewayInterface::createTicket`: create the ticket in one transaction, return the id or throw having created nothing.
4. Authorization: the existing `Contracts\AccessPolicyInterface` (ADR-003) with new abilities in `Todo\TodoAbility` (`@api`): `todo.use` (use the module at all; subject `('user', $userId)`) and `todo.convert` (convert to ticket; the edition may map it to its own "create ticket" right). There is deliberately no `todo.view_others` and no `todo.admin`: the ability list is a public contract, and an ability that does not exist cannot be granted.
5. Audit: an optional `callable` hook (the `Audit\AuditService::afterLog` style). Core emits only coarse events with ids and counts, never text: `todo.item.convert` (item id, ticket id), `todo.item.delete_bulk` (count). Creation, edit and completion are not audited: they are private and high volume.

`convertToTicket` flow, in order: owner and ability check, load item (owner-scoped), return the stored ticket id with `code: already_converted` if
`converted_ticket_id` is set, take the reservation (one compare-and-set `UPDATE ... SET convert_token = ?, convert_started_at = now WHERE item_id = ? AND owner_user_id = ? AND converted_ticket_id IS NULL AND (convert_token IS NULL OR convert_started_at < now - 300 s)`; zero rows affected returns `409 conflict`),
call the converter, then store `converted_ticket_id`, add a `ticket` link, clear the token, optionally complete the item. If the converter throws, the token is released and nothing is stored. The one residual duplicate window is a converter call that outlives the 300 s reservation and is overtaken by a retry; the same residual risk and mitigation (an audit row) as the Panel ledger.

### 8.4 Testing helpers shipped in Core (ADR-009)

`Testing\InMemoryTodoOwnerDirectory`, `InMemoryTodoLinkResolver`, `InMemoryTodoTicketConverter`, plus conformance cases the editions extend:
`TodoOwnerDirectoryConformanceTestCase`, `TodoLinkResolverConformanceTestCase`, `TodoTicketConverterConformanceTestCase`.

## 9. Edition integration contract

What RivetIT and RivetMSP must each implement. Everything in this section lives in the edition, none in Core.

| Item | Requirement |
|---|---|
| **Switch** | A setting (suggested `core.todo.enabled`, default 0, same style as RivetMSP `core.itsm.enabled` in `includes/core_module_gates.php`). Off: nav hidden, pages 404, `api/v1/todos` answers `503 module_disabled`, no code path touches the tables. |
| **User identity** | Resolve the owner from the authenticated session (web) or bearer token (mobile). Pass that id to Core. Never read an owner id from a request parameter or body. Mobile tokens that are bound to a different user than the session user must not be accepted. |
| **Eligibility** | `TodoOwnerDirectoryInterface::isEligible()`: technician and admin accounts only; deny module-only logins (the RivetIT module-only containment, v1.13.0) unless the maintainer decides otherwise (open question 7), deny contacts and RivetPanel principals. |
| **Ability mapping** | Map `todo.use` to "is an active staff account", the same for admin and technician, so the role matrix does not change. Map `todo.convert` to the edition's create-ticket right. Deny every unknown ability (RivetIT's `default => false` arm; the RMM adoption doc shows the same trap). Do not map anything to an ability that grants cross-user access: none exists. |
| **Ticket link and convert adapter** | Implement `TodoLinkResolverInterface` and `TodoTicketConverterInterface` over `tickets`, `clients`, `assets` and the projects module. RivetMSP: `canLink` and `describe` must apply per-client access (`enforceClientAccess`), so a technician who lost access to a client sees "unavailable", never the client's name. RivetIT (single-tenant): a module role check. Projects: only if the edition has the module, else omit it from `supportedTypes()`. |
| **Navigation** | One "To-do" entry in the technician nav, and a My Day count badge if cheap. Hidden when the module is off or the user is ineligible. It lives with the user's personal items (beside the profile or the dashboard), not under an admin or settings group. |
| **UI** | The edition renders lists, My Day, item editor, subtask rows, repeat picker from the Core services and view arrays. Core ships no HTML. Use Core `Ui` helpers where they fit. All user text is escaped on output, as everywhere else. |
| **Mobile route** | A flat per-resource file `api/v1/todos.php` (RivetIT routes api/v1 as flat per-resource files; resource/verb subfolders are not routed) that authenticates, resolves the owner, builds the request and calls `TodoApi`. Android work lands in the mobile repository after slice 3. |
| **Migrations and `db.sql`** | Call `MigrationRunner::run()` with `CoreMigrations::all()` from the updater; add the 0063 id and the three tables to `db.sql`; bump the edition's DB version (EDITION_CHECKLIST steps 2 and 3). |
| **Backups and exports** | Decide knowingly: tables are in the database backup (needed); exclude them from any customer-facing data export, support bundle and the reporting views. |
| **Conformance** | Extend the three conformance cases in the edition's CI against a scratch database. |

## 10. Privacy rules and isolation

The rule: **a to-do item is readable and writable only by `owner_user_id`, whatever role that user or any other user has.**

How Core enforces it:

1. **No path takes an owner other than the caller.** Every public method takes the acting owner and builds every SQL statement with `owner_user_id = ?` on the target table, including joins (`todo_item_links` repeats the column for this reason). There is no method that lists across owners, no `findById` without an owner, no admin override argument. A code review rule: grep for `FROM todo_` in `src/Todo` must show an owner predicate on every statement; a test enforces it (below).
2. **Ownership of related rows is validated, not assumed.** A `list_id`, `parent_item_id` or link target from a request must belong to the same owner; a foreign id answers `404 not_found`, the same as a missing one.
3. **IDs are not secrets, so they are not the defence.** Sequential ids are fine because the owner predicate decides; the response never distinguishes "not yours" from "gone".
4. **Surfaces that must never carry item text:** audit rows (ids and counts only), `audit_events` metadata, the Reporting views catalogue (the module registers none), Webhooks `EventCatalog` (no events), MCP tools (none; an MCP-linked agent acts for a user and could otherwise read their list), the `Search` areas of editions, error messages and logs (log item ids, never titles or notes), the Retention module (no automatic text export), and the edition's "recent activity" widgets.
5. **Admins:** an administrator uses the module exactly like a technician, on their own rows. The admin database tooling (backup download, SQL access) exists in both editions and is outside what a module can prevent. The doc and UI must say plainly: private from other users in the application, not encrypted against someone with database access. Optional encryption of `title` and `notes` through `Crypto` (ADR-011 envelope) is the upgrade path (open question 3); it is not in slice 1 because it removes SQL search and sorting on those columns and adds a key-loss failure mode.
6. **User removal:** an owner's rows must not become visible to anyone when the owner is disabled or deleted. They stay unreadable (ineligible owner means every method answers `forbidden`). Hard purge of a deleted user's rows is an open question (5).
7. **Client portal and panel principals are never eligible.** The service checks `isEligible()` first on every call (not only at login), so a demoted account loses access immediately.

How it is tested (all in Core, no edition code):

- `Todo\IsolationTest` (integration, scratch database, the standard Core test DB): create users 1 (admin-like) and 2; user 1 creates lists, items, subtasks, links; then, acting as user 2 and as a user whose directory entry says "admin", every service and view method with user 1's ids: read, update, complete, delete, move, reorder, link, convert, pin, `since()`. Each must return `404 not_found` and change nothing (assert row hashes before and after). Also assert no method exists that accepts a second owner (reflection test over the `@api` signatures).
- A static check (`tests/Security/TodoOwnerPredicateTest`): parse the SQL string literals in `src/Todo/*.php` and fail if a `todo_*` statement lacks an `owner_user_id` predicate, with a short allow-list for the schema DDL. A new query cannot be added without it.
- A leak test: run each service operation with an audit hook, the log sink and a webhook transport recording everything; assert that no recorded string contains the item title or notes.
- Adapter contracts: the three conformance cases (eligibility rules, "describe never returns an id the user may not see", "createTicket creates nothing on failure").
- Negative-surface tests: the Reporting catalogue and `EventCatalog` have no `todo` entries; the api-surface snapshot has no ability containing `view_others`.
- Mobile (slice 3): the same isolation matrix over `TodoApi` with two bearer identities, plus a request that tries `?owner=`, `?user_id=` and a body `owner_user_id`, which must be ignored.

## 11. API surface and semver impact

- Public additions (all `@api`, new, additive): `Todo\TodoService`, `TodoViews`, `RepeatRule`, `RepeatCalculator`, `TodoAbility`, `TodoLimits`, `TodoSchema`, `TodoTicketDraft`, `TodoResult` (if used), the three `Contracts` interfaces, and the `Testing` helpers. `Todo\Http\TodoApi`, `TodoRequest`, `TodoResponse` in slice 3.
- Public non-PHP: three tables, migration id `0063_todo_module`, the `link_type` vocabulary and the priority values, the two abilities `todo.use` and `todo.convert`, the `api/v1/todos` wire format (section 12).
- Semver: **minor** (new classes, new migration, new interfaces nobody implements yet). No existing class, method, table or event changes. It is not a breaking change for an edition that does nothing. An edition that does not call the module is unaffected except that the migration creates three unused tables, so `db.sql` and the updater must still add the id (EDITION_CHECKLIST step 3).
- Release steps: tag the new types; regenerate `tests/api-surface.json` and `docs/api-surface.md` (`scripts/api-surface-check.php`, `scripts/public-api-table.php`); add `docs/PUBLIC-API.md` rows (contracts table, flags row for the abilities); update the migration id lists in `tests/Integration/MigrationAndAuditTest.php` and `docs/modules/migration.md`; add `docs/modules/todo.md` in the standard page template and a row in `docs/modules/README.md`; add the CHANGELOG entry.
- Later additions follow ADR-004: a new capability (for example encrypted notes) is a new optional companion interface, never a new method on one of the three.

## 12. Mobile endpoint (slice 3): `api/v1/todos`

A flat resource file in each edition; bearer token resolves to a technician user; Core's `TodoApi` handles everything below. Plain JSON, the same envelope the edition's other mobile endpoints use.

| Method and path | Purpose |
|---|---|
| `GET /todos/lists` | the owner's lists and the built-in view counts |
| `POST /todos/lists`, `PATCH /todos/lists/{id}`, `DELETE /todos/lists/{id}` | list management |
| `GET /todos/items?list_id=&view=my_day|overdue|upcoming&include_done=&cursor=` | paged items with subtasks nested and links described |
| `GET /todos/items?since=<updated_at cursor>` | sync: changed items and tombstones since the cursor |
| `POST /todos/items` | create (optional `client_uuid`, so an offline retry does not duplicate) |
| `PATCH /todos/items/{id}` | edit fields, complete, reopen, pin to My Day, move, set or clear a link |
| `DELETE /todos/items/{id}` | soft delete |
| `POST /todos/items/{id}/convert` | convert to ticket; `200 already_converted` on repeat |

Rules: the owner always comes from the token; `owner`, `user_id` and `owner_user_id` in query or body are ignored. Per-token rate limit through the existing `RateLimit` helper, as `DeviceApi` takes one. Errors: `{error, code}` like the RMM API. The Android app can ship only after the app repo lands screens; the repo pairing is outside this document. Per the Android-API-gap lesson: a web feature may lack a matching mobile endpoint, so the mobile project's scope is confirmed against this slice before screens are planned.

## 13. Test plan

| Layer | What |
|---|---|
| Unit | `RepeatCalculator`: daily/weekly/monthly, intervals, weekday masks, month-end clamping (31 to 30, 29 to 28 in a non-leap February), anchor on due date when completed late, DST-safe because dates, not times; `RepeatRule` validation; view filtering with a fixed `ClockInterface` and timezones either side of midnight (owner is UTC+13 and UTC-11 on the same instant); limits and validation matrix; `TodoResult` codes. |
| Integration (scratch DB) | migration 0063 runs twice with no change (idempotent) and appears in `pending()`/`run()` lists; CRUD, reorder, subtask depth refusal, move between lists; complete repeating spawns exactly one next row and copies subtasks and links; convert flow including converter throwing, double submit, expired reservation; soft delete and `since()` tombstones; a 5000-item owner stays inside the page and query budget (indexes used, `EXPLAIN` in a bench note). |
| Isolation and privacy | as listed in section 10. This is the release gate for the module: a failing isolation test blocks the tag. |
| Conformance | kit cases for the three contracts, with an intentionally flawed reference implementation to prove the kit fails it (the `tests/Conformance/Reference/Flawed*` pattern). |
| API snapshot | regenerate and review the diff of `tests/api-surface.json`; only additions. |
| Edition (not in Core) | each edition adds adapter tests against its own scratch database (client-limited technician cannot link or see a client; module-only login refused; convert creates a ticket in that edition's ticket rules) and runs the Core conformance cases. |
| Mobile (slice 3) | `TodoApi` request/response tests, the isolation matrix over two identities, offline `client_uuid` replay, `since` sync. |
| Live smoke (per the verification discipline) | on a beta instance with a real database: log in as two technicians and an admin, prove the admin cannot see a technician's items in the UI or by id, create, complete a repeating item, convert to a ticket and open the ticket. |

## 14. Slice breakdown

1. **Slice 1: core engine and web UI.** Migration 0063, `TodoSchema`, services, views, repeat maths, contracts, in-memory helpers, conformance cases, isolation and leak tests, `docs/modules/todo.md`, api-surface regeneration, CHANGELOG. Editions (separate PRs in their repos): switch, adapters, nav, lists, My Day, items with notes, due date, priority, checkbox, subtasks. No repeat, no links, no convert: those return `invalid` until their slice. (The schema carries all the columns from the start; migrations are append-only.)
2. **Slice 2: repeat, links and convert to ticket.** `RepeatCalculator` wiring on completion, link resolver and ticket converter contracts used by the editions, convert flow and reservation, project link where an edition has projects.
3. **Slice 3: mobile endpoint.** `Todo\Http\TodoApi`, `client_uuid` idempotency, `since` sync, rate limit, edition `api/v1/todos.php` routes, Android screens in the mobile repository.
4. **Later, only if asked:** reminders (needs a Jobs handler and a notification contract), encrypted notes, Retention purge of old completed items, MCP read tool for the owner's own list.

Each slice is its own Core PR and tag; each edition adopts through the normal EDITION_CHECKLIST (pin bump, migration, adapters, switch off by default, then enable on beta first).

## 15. Risks

- **A future query forgets the owner predicate.** Mitigated by the static predicate test and the isolation matrix being a tag gate.
- **Mobile `since` sync and soft delete grow the table.** A purge for old completed and deleted rows comes with the Retention module later; until then the 5000 items per owner cap bounds it.
- **Repeat and time zones.** Using dates (not timestamps) removes DST bugs but the owner's "today" depends on a correct timezone; fall back to UTC and surface the setting in the edition profile.
- **Convert-to-ticket duplicates.** Residual window described in 8.3; audit row and idempotent replay limit the damage.
- **Admin trust.** The privacy claim is application-level; say so in the UI help text so nobody believes the database is sealed.
- **Edition drift.** Mitigated by Core owning the logic and the kit owning the adapter behaviour.

## 16. Open questions for the maintainer

1. **My Day semantics.** Computed (due today or overdue) plus an explicit "pin to My Day" that resets daily, as designed here, or computed only (no `my_day_date`)? The pin costs one column and a button.
2. **Mobile sync and soft delete.** Keep `deleted_at` tombstones and `updated_at` sync now (recommended, avoids a second migration), or hard delete and re-fetch the full list on every sync?
3. **Encrypt title and notes?** Plain text with an honest "private from other users, not from database access" statement (this design), or envelope-encrypt both from slice 1 (stronger against an admin with SQL access, but no search or sort on text and a key-loss failure mode)?
4. **Completing a parent with open subtasks.** Complete all subtasks automatically (recommended), refuse, or leave them open?
5. **Departing users.** When a technician is disabled or deleted, keep their items unreadable forever, purge after N days, or hand them to nobody? Admins cannot read them in any case under the stated rule.
6. **Result type.** Reuse `Rmm\Technician\ActionResult` (no new type, but the Todo module then depends on the Rmm namespace) or add `Todo\TodoResult` (a small duplicate, recommended)?
7. **Module-only logins and role limits.** RivetIT's module-only technician accounts: allow the to-do for them, or keep them out as the containment rules suggest? Should RivetMSP's client-limited technicians get a personal list (this design says yes; the list holds no client data unless they link a client they may access)?
8. **Project links.** Do both editions have a projects module the link can point at, or does `project` stay out of `supportedTypes()` in one edition for now?
9. **Item caps.** Is 5000 items and 100 lists per owner right, and are 20000 characters of notes enough?
10. **Convert behaviour.** After converting, complete the item automatically, leave it open with the ticket link, or let the user choose in the dialog? Default recommended: leave it open, linked, and offer "mark done".
11. **Ticket body from subtasks.** Copy subtasks into the ticket body as a checklist (recommended) or ignore them?
12. **Naming.** Namespace `RivetCore\Todo`, tables `todo_*`, ability prefix `todo.*`, module setting `core.todo.enabled`; acceptable, or prefer "tasks" (which collides with Workflow tasks and is why this uses "todo")?
13. **Timing.** Slice 1 can be tagged after #168 merges to avoid a renumbering race on 0062/0063, or in parallel with a rename later if needed. Which order do you prefer?
