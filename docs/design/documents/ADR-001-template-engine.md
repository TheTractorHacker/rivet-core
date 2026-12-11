# ADR-001: Template engine and variable syntax

Status: **Accepted 2026-12-11 by the maintainer.**

## Context

Documents (SOW, estimates, checklists, handover packs) must be filled from records the platform already holds. Core already has an audited, logic-less renderer for webhook bodies (`Webhooks\PayloadTemplate`: `{{path|filter}}`, no code execution, size caps). Stored templates embed whatever syntax is chosen, so the choice is hard to reverse.

## Options considered

- (a) Extend the PayloadTemplate grammar with a minimal block syntax (`{{#if}}`, `{{#each}}`, `{{> section}}`), no new dependency. **Chosen.**
- (b) Vendor Twig or Mustache. Rejected: new supply-chain surface, Twig is a language with sandboxing to get right.
- (c) HTML with data attributes and server-side DOM processing. Rejected: hard for authors, harder to test deterministically.

## Decision

Option (a), implemented as `RivetCore\Documents\Merge`. It is a separate class derived from the PayloadTemplate grammar; PayloadTemplate itself is untouched so webhook behaviour cannot change. Logic-less: conditions test presence or equality with a quoted string only, no expressions, no function calls, no filesystem or network, no objects. HTML escaping of merged values is on by default and there is no raw filter. Reusable sections are partials resolved from a supplied map (stored templates in `TemplateRenderer`), depth-limited. Missing values are reported, not silently blank. Pure and deterministic (the date filter accepts ISO 8601 only and never reads the clock).

## Consequences

Authors cannot compute anything in a template (totals, grouping): the edition's context provider must supply derived values. A literal `{{` cannot be written. Two similar grammars exist in Core until a later task decides whether PayloadTemplate should delegate.

## Cost if wrong

Medium-high: every stored template and the starter library embed the syntax; a switch means migrating all of them.
