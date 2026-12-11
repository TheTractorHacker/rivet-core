# ADR-011: Accounting integration boundary

Status: **Accepted 2026-12-11 by the maintainer.**

## Context

The platform must not become a ledger.

## Options considered

- (a) Push customers, items and invoices only; never import a ledger; estimates stay in Rivet. **Chosen.**
- (b) Also push estimates. Rejected for now.
- (c) Two-way payments. Rejected.

## Decision

Option (a), using the existing accounting entity map in the editions; a rate-card item mapping is added later. Nothing in Core.

## Consequences

Payments and reconciliation stay in the accounting system.

## Cost if wrong

Duplicated bookkeeping and reconciliation bugs.
