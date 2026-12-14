# Personal to-do: design

Status: built (2026-12-14). Replaces the larger design in PR #179, which is closed in favour of this one.

## Intent

"Like Microsoft To Do or Vikunja, just for the little things versus a sticky note." One private list per technician, in RivetIT and
RivetMSP alike. It is deliberately small: it must stay small. Tickets are for customer work, Workflow tasks are for shared work.

## What it is

- ONE list per technician. No named lists.
- An item: title (500 characters), optional notes (5000), optional due date, a star, a done tick.
- Due date: Today, Tomorrow or a picked date. Open items due before today are flagged overdue. A ticked item is never overdue.
- Starred items sort to the top, then by due date (soonest first, no date last), then oldest first.
- Ticking moves an item to a collapsed Done section. "Clear done" removes them.
- At most 2000 open items per technician.

## What it is not

No subtasks, repeats, ticket links, convert-to-ticket, sharing, assigning, reminders, notifications, encryption, retention rules,
reports, webhooks, MCP tools or admin view. Nothing in the table leaves room for a second reader; adding one would be a new
migration and a new review, not a flag.

## Privacy rule

Every SQL statement in `RivetCore\Todo` filters on `owner_user_id`, bound from the owner argument the edition takes from its session.
Someone else's item and a missing item both throw `TodoNotFound` with the same message. There is no "all owners" method. A static
test (`TodoStaticOwnerPredicateTest`) fails if any string mentioning `todo_items` lacks the predicate, or if code outside
`src/Todo` touches the table. Audit, search, reporting views and the Power BI feed do not read the table.

## Shape in Core (follows Documents and ADR-003/004)

| Piece | Choice |
|---|---|
| Namespace | `RivetCore\Todo`: `TodoService`, `TodoItem`, `TodoRules`, `TodoNotFound`, `TodoLimitReached`, `TodoDisabled` |
| Table | `todo_items`, migration `0063_todo_items` (`CREATE TABLE IF NOT EXISTS`, no foreign keys, no rows written, nothing altered) |
| Owner | an integer user id passed to every method. No owner-directory contract: Core never looks a user up, so there is nothing for an edition to implement |
| Authorization | optional `AccessPolicyInterface`; ability `todo.use` for the owner (subject type `todo`). The edition maps it to its technician and administrator roles, never to client-portal or module-only logins. A no throws `AccessDenied` |
| Switch | `core.todo.enabled`, default off. `TodoService::isEnabled(SettingsInterface)` for the nav; a service built with settings throws `TodoDisabled` when off |
| Time zone | the service is built per request with the technician's zone; it decides "today" |
| Sync later | soft delete (`deleted_at`) and `updated_at` are kept; `changedSince()` returns changed rows including deleted ones. The `api/v1/todos` endpoint is an edition task and is not part of this change |
| New interfaces | none, so ADR-004 has nothing to add; the public classes are `@api` and Provisional |

## Table `todo_items`

`id`, `owner_user_id`, `title`, `notes`, `due_date` (date, the owner's calendar day), `starred`, `completed_at`, `created_at`,
`updated_at`, `deleted_at` (UTC). Indexes `(owner_user_id, deleted_at, completed_at)` and `(owner_user_id, updated_at)`. Plain
portable SQL only (no vendor hints), tested on MariaDB 11 and MySQL 8.0.

## Decisions worth knowing

- The 2000 cap counts open items only and is checked inside a transaction; two simultaneous adds by the same technician can overshoot by one. Not worth a lock for a personal list.
- Done items are not capped; "Clear done" is the user's tool. Soft-deleted rows are kept for sync; a purge of old deleted rows is an edition cron task if it ever matters.
- A write that changes nothing still succeeds (MySQL reports changed rows, not matched rows), so success is decided by re-reading the owner-filtered row.
