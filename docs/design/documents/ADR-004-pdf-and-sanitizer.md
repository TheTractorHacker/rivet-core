# ADR-004: PDF engine and HTML sanitizer ownership

Status: **Accepted 2026-12-11 by the maintainer.**

## Context

Both editions already vendor TCPDF and a PDF-safe HTML sanitizer (`includes/pdf_safe_html.php`, identical copies). Core's composer requirements are deliberately small and TCPDF needs a recent PHP.

## Options considered

- (a) Keep TCPDF in each edition; move the sanitizer into Core as the single audited copy; Core outputs sanitized HTML. **Chosen.**
- (b) Add dompdf or mPDF to Core. Rejected: new dependency and supply-chain surface.
- (c) Headless browser. Rejected: heavy runtime requirement on customer servers.

## Decision

Option (a). Core never renders PDF. The sanitizer is pure DOM code and will move to Core as one audited copy in a LATER task; this ADR only records the decision, and no sanitizer code moves in phase 1. Starter templates must be written in simple HTML that TCPDF can lay out.

## Consequences

TCPDF's limited CSS constrains template design. Until the sanitizer moves, two copies exist.

## Cost if wrong

Layout rework of every starter template if TCPDF proves too weak; a new dependency if option (b) is later needed.
