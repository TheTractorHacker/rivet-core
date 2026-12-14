# ADR-007: Custom fields

Status: **Accepted 2026-12-11 by the maintainer.**

## Context

Three overlapping systems exist (MSP structured docs, ITFlow `custom_fields`, Core `rmm_custom_fields`). A fourth would make it worse.

## Options considered

- (a) One Core-owned typed field system generalised from `Rmm\Fields` and structured docs. Deferred.
- (b) Leave per-edition; for templates, keep required-field definitions inside the template version. **Chosen for phase 1.**
- (c) Revive ITFlow `custom_fields`. Rejected.

## Decision

Option (b) now: `meta_json.required_fields` is a list of context paths a document needs; `TemplateRenderer` reports those missing or empty. Revisit (a) only when a second consumer needs scopes such as project or template. Do not revive (c). Not built beyond the metadata hook.

## Consequences

Template-defined fields are paths, not typed form fields.

## Cost if wrong

A fourth overlapping system, or a later migration of values.
