# ADR-003: Upgrading shipped templates without overwriting customised copies

Status: **Accepted 2026-12-11 by the maintainer.**

## Context

Requirement: upgrades never overwrite customer-customised templates; when a new default exists the organisation can review the difference and adopt it.

## Options considered

- (a) Never touch customised copies; show a new-version flag and a three-way diff to adopt. **Chosen, combined with (b).**
- (b) Overwrite untouched copies automatically, notify on customised ones. **Chosen, combined with (a).**
- (c) Fork on edit with no link to the shipped template. Rejected: the library drifts and nobody updates it.

## Decision

Untouched copies (the current version is a `builtin` version whose hash equals the shipped one) update automatically to the new shipped version. A customised copy is never modified: it gets a new-version flag, and the organisation sees a three-way diff (base = the shipped version it was copied from, theirs = the organisation's copy, ours = the new shipped version) and may adopt, which creates a new draft and is audited. The base text of every shipped version is kept in the package and in `doc_template_versions` (`source = builtin`). Phase 1 only provides the data model (`source`, `based_on_version_id`, hash); the seeder and diff are phase 2.

## Consequences

The package must keep every shipped version's text forever. Diffs are of template source, not rendered output.

## Cost if wrong

Silent overwrite of customer work (breaks requirement 10), or a library no one updates.
