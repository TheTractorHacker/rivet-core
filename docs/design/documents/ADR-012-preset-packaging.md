# ADR-012: Preset packaging

Status: **Accepted 2026-12-11 by the maintainer.**

## Context

Presets bundle a project template, document templates, workflow template, tasks and deliverables.

## Options considered

- (a) A versioned JSON manifest in the Core package, installed by an idempotent installer keyed on preset id and version. **Chosen.**
- (b) SQL migrations per preset. Rejected: tied to schema versions.
- (c) Export and import of an organisation's own configuration. Later, to let users build their own presets.

## Decision

Option (a). Shared by data, not code: each edition installs from the same manifests. Not built in phase 1.

## Consequences

Manifests must keep working across schema changes (a compatibility check belongs in the installer).

## Cost if wrong

Presets tied to schema versions and hard to update.
