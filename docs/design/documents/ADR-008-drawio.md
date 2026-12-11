# ADR-008: draw.io and diagrams

Status: **Accepted 2026-12-11 by the maintainer.**

## Context

Infrastructure documentation needs network and rack diagrams.

## Options considered

- (a) Store `.drawio`, `.drawio.png` or `.svg` as attachments with a rendered preview and a link to open in the user's own tool. **Chosen.**
- (b) Embed the `embed.diagrams.net` iframe. Rejected for v1: third-party origin, CSP and privacy change.
- (c) Self-host the draw.io web app. Later, behind an off-by-default setting; licence to be confirmed before use.

## Decision

Option (a) for v1. Nothing fetches an external diagram service without an administrator opting in. Not built in phase 1.

## Consequences

No in-browser editing in v1.

## Cost if wrong

With (b): a weaker CSP and customer topology leaking to a third party.
