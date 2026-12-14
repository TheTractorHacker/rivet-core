# ADR-010: Secret handling in infrastructure documents

Status: **Accepted 2026-12-11 by the maintainer.**

## Context

Generated documents are sent to customers; credentials must never be in them.

## Options considered

- (a) Credentials only as references (`[[credential:N]]`) to the vault, reveal re-checking the reader's permission, generated PDFs mask them; a linter flags password-looking content. **Chosen.**
- (b) Allow secret field kinds inside documents. Rejected.

## Decision

Option (a). The merge context contract forbids secret values: `MergeContextProviderConformanceTestCase` fails a provider that returns a key named like a password, token, secret, api key, private key or credential. Structured docs keep their own encrypted field kind outside this engine. Template linter: later task.

## Consequences

Authors must use references and the reader needs vault access to see them.

## Cost if wrong

Credentials in a PDF sent to a customer.
