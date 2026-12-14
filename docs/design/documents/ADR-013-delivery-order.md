# ADR-013: Delivery order across editions

Status: **Accepted 2026-12-11 by the maintainer.**

## Context

IT and MSP are separate repositories on different database baselines; a schema change in an edition is written twice.

## Options considered

- (a) Core package first (no UI), MSP surface first (commercial value), IT adopts the Core package for its own surfaces. **Chosen.**
- (b) MSP first, then port. Rejected: duplicate code.
- (c) IT first. Rejected: lower commercial value.

## Decision

Option (a). Every new table that can be Core-owned is Core-owned. Phase order: 0 ADRs, 1 engine and versioning (this change), 2 seeding and adopt, 3 sign-off, 4 labor classifications and pricing history, 5 SOW builder, 6 lifecycle gates, 7 starter library, 8 infrastructure docs, 9 financials, 10 presets, 11 UX.

## Consequences

Editions lag Core until they bump their database version and add a provider.

## Cost if wrong

Two diverging implementations, as with the task features today.
