# To-do (personal)

## Overview

`RivetCore\Todo` is a small private to-do list for technicians: one list per person, items with a title, optional notes, an optional
due date and a star, a tick that moves an item to a Done section, and "clear done". Design and scope:
[../superpowers/specs/2026-12-14-todo-module-design.md](../superpowers/specs/2026-12-14-todo-module-design.md).

- **Owns:** `todo_items`, created by migration `0063_todo_items` (additive, idempotent, writes no row).
- **Off by default:** switch `core.todo.enabled`. With it off no edition behaviour changes.
- **Private:** every statement filters on `owner_user_id`; another person's item and a missing item both answer `TodoNotFound`; there is no
  view-all for administrators.
- **Limits:** 2000 open items per owner, title 500 characters, notes 5000 (`TodoRules`).

## Contracts an edition must implement

None new. The edition supplies what the service constructor takes:

- `Database\DatabaseInterface`, `Contracts\ClockInterface` (required);
- the technician's `\DateTimeZone` (optional, default UTC; it decides "today" and overdue);
- `Contracts\SettingsInterface` (optional): when given and `core.todo.enabled` is not on, every call throws `TodoDisabled`;
- `Contracts\AccessPolicyInterface` (optional): ability `todo.use` for the owner, subject type `todo`; a no throws `AccessDenied`.

## Key classes

<!-- skip: needs a database -->
```php
use RivetCore\Todo\TodoService;

$todo = new TodoService($database, $clock, new DateTimeZone($user['timezone']), $settings, $policy);
$item = $todo->add($userId, 'Call Alice back', 'today', starred: true);
$todo->update($userId, $item->id, ['due' => 'tomorrow', 'notes' => 'ask about the VPN']);
$todo->complete($userId, $item->id);
foreach ($todo->open($userId) as $i) { echo $i->title, ' ', $i->dueState, "\n"; }   // overdue | today | upcoming | none
$todo->clearDone($userId);
```

| Method | Does |
|---|---|
| `add`, `get`, `update` (`title`, `notes`, `due`, `starred`), `setStarred` | the item |
| `complete`, `reopen`, `delete` (soft), `clearDone` | state changes |
| `open` (starred, due soonest, no date last, oldest), `done` (newest first) | the two lists |
| `openCount`, `overdueCount` | nav badge |
| `changedSince($owner, $since)` | sync feed for a later mobile endpoint: deleted rows included, 500 per call, idempotent upserts |
| `TodoService::isEnabled($settings)` | the switch, for the nav |

## Configuration

`core.todo.enabled` (`1`/`true`/`on`/`yes` = on; anything else, including unset, is off).

## How it fails

Bad input throws `InvalidArgumentException` with a message fit to show. Missing, deleted or someone else's item: `TodoNotFound`.
Over 2000 open items (add or reopen): `TodoLimitReached`. Switch off: `TodoDisabled`. Policy says no: `AccessDenied`. Owner id below 1:
`InvalidArgumentException`.

## Security notes

Item text is private personal data: it is not audited, not in reporting views, not in webhooks, MCP or search. Not encrypted at rest
(a decision, see the design). Notes and titles are plain text: the edition must HTML-escape on output. The owner id must come from the
signed-in session, never from a request parameter.

## Edition integration (exact steps)

The same in RivetIT and RivetMSP.

1. **Database.** Add a database-version step that runs `RivetCore\Migration\MigrationRunner` (it applies `0063_todo_items`). In `db.sql`
   add the `todo_items` DDL from `RivetCore\Todo\Migration\TodoSchema::tables()` and the id `0063_todo_items` to the
   `rivet_core_migrations` row list ([EDITION_CHECKLIST.md](../EDITION_CHECKLIST.md) section 2).
2. **Setting.** A `core.todo.enabled` entry in the module toggles (default off), set from the same admin screen as the other `core.*` switches.
3. **Ability `todo.use`.** In the edition's `AccessPolicyInterface` adapter: true for technician and administrator accounts, false for
   client-portal users, module-only logins and unknown abilities (deny by default).
4. **Service factory.** One function building `TodoService` per request: edition database adapter, clock, the signed-in user's time
   zone, settings, policy. Return `null` when the switch is off.
5. **Page.** One technician page, `todo` (RivetIT `todo.php`, RivetMSP its equivalent), owner = session user id, CSRF on every POST:
   - GET: add box (title, due: Today / Tomorrow / date, star), the open list (star, tick, title, due chip, overdue in red, edit/notes
     inline, delete), a collapsed "Done (n)" section with "Clear done" and untick.
   - POST actions: `add`, `update`, `toggle` (complete/reopen), `star`, `delete`, `clear_done`. Map `TodoNotFound` to 404,
     `TodoLimitReached`/`InvalidArgumentException` to an inline message, `AccessDenied` to 403.
6. **Nav.** A "To-do" entry in the technician menu, shown only when the switch is on and `todo.use` is allowed, with an overdue badge from
   `overdueCount()`.
7. **Later, not now:** `api/v1/todos` (flat per-resource file in RivetIT-style routing): `GET` (open + done, or `?since=` via `changedSince`),
   `POST`, `PATCH /{id}`, `DELETE /{id}`, `POST clear_done`, owner = the API token's user.
8. **Do not** add an admin list, a report, a search hit, an audit row with item text, or a webhook for this module.

## Used by

RivetIT and RivetMSP: no adopter yet.

## Links

[Design](../superpowers/specs/2026-12-14-todo-module-design.md) | [ADR-003](../architecture/ADR-003-authorization-contract.md) | [Edition checklist](../EDITION_CHECKLIST.md)
