# ADR-006: Approval and sign-off record

Status: **Accepted 2026-12-11 by the maintainer.**

## Context

Customers and staff must approve generated documents (SOW, change requests, acceptance forms). Existing pieces: `Rmm\Approvals\ApprovalService` (state machine, one decision, frozen payload hash), IT task approvals (recipient binding), per-feature signature columns.

## Options considered

- (a) One append-only sign-off record with a frozen content hash and recipient binding, generalised from `ApprovalService`, worded as an approval record. **Chosen.**
- (b) Integrate a third-party e-signature service. Rejected: cost, data sharing, dependency.
- (c) Keep ad-hoc per-feature columns. Rejected: no common evidence model.

## Decision

Option (a). A record holds the document and version, the SHA-256 of the exact content approved, the signer identity (portal login or emailed single-use token bound to the recipient), typed name, time, IP and user agent, and links to the audit row. Rows are never updated or deleted; a later decision is a new row. A hash mismatch refuses approval. Requester cannot approve their own request; one decision per request; expiry. Wording everywhere (UI, PDF, docs): "approval record". **Legal disclaimer wording:** "This approval record shows who approved this exact document, when, and from where. It is not a qualified or advanced electronic signature and makes no claim of compliance with the ESIGN Act, UETA, eIDAS or any other law. Whether it is enough for a given contract is for the organisation and its legal adviser to decide." Not built in phase 1 (phase 3).

## Consequences

Some customers will want a certified e-signature product; the record keeps enough data (hash, version) to attach one later.

## Cost if wrong

Weak evidentiary value, or a legal claim the product cannot support.
