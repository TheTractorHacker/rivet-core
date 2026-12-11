# ADR-005: Pricing history

Status: **Accepted 2026-12-11 by the maintainer.**

## Context

Approved estimates and completed charges must keep the price they were approved at, whatever the rate card says later. Today a labor type has a single current rate.

## Options considered

- (a) Effective-dated rate cards (default, client and contract scope) plus an immutable price snapshot copied onto each estimate and charge line at approval. **Chosen.**
- (b) An append-only change log only. Rejected: cannot answer "what was the rate on this date" cheaply.
- (c) Keep the flat current rate. Rejected: past totals become unexplainable.

## Decision

Option (a), in the MSP edition first (labor classifications are an MSP concern); Core would only ship a generic effective-date resolver if the IT edition needs one. Starter rates (any example classification names or prices) are an optional "load examples" action an administrator runs explicitly, never installed or defaulted, and seed code and tests must not contain them as defaults. The migration that introduces rate cards must backfill the current labor-type rates as the first effective row, proven on a scratch database first. Not built in phase 1.

## Consequences

Snapshot columns are added to quote and charge lines in each edition (two schema changes).

## Cost if wrong

Altered past invoices, or totals that cannot be explained; mismatch with the accounting system.
