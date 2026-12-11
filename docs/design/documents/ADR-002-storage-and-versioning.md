# ADR-002: Template storage and versioning

Status: **Accepted 2026-12-11 by the maintainer.**

## Context

Templates must be editable by organisations, have history, and ship with defaults. Approved or issued documents must be explainable later, so a version that has been used must never change.

## Options considered

- (a) DB rows with immutable versions (draft, published, archived); shipped defaults live as versioned files in the package and are copied in by a seeder. **Chosen.**
- (b) Files only. Rejected: no per-organisation editing.
- (c) DB only, no shipped source. Rejected: nothing to diff an upgrade against (ADR-003).

## Decision

Option (a). Tables `doc_templates` and `doc_template_versions` (migration 0059, additive, no foreign keys). Content (`body`, `meta_json`, `content_hash`) is writable only while a version is a draft, by one UPDATE guarded with `AND state = 'draft'` whose row count is checked; publishing takes the template row lock, archives the previous published version and writes an audit row in the same transaction. A SHA-256 over body and canonical metadata is stored and re-checked on publish and by `verify()`. `based_on_version_id` records lineage; `source` is `builtin` or `custom`. `client_id` 0 is the organisation, otherwise a client scope (same convention as the rmm tables). Required fields live in the version metadata (ADR-007).

## Consequences

A published template can only be changed by a new version. Rows are kept forever (storage is small). The hash detects out-of-band edits but a database administrator can rewrite hash and body together; tamper evidence beyond that needs the audit hash chain, which the publish event feeds.

## Cost if wrong

High: re-modelling versions after organisations hold data is a risky migration.
