# ADR-0006: v0.4 prod tranche — close audit bypasses before any surface work

Status: accepted. Date: 2026-09-10. Source: `docs/audits/DEEP_DIVE_AUDIT_V04.md`.

## Context

Deep-dive found 5 Critical bypass-class defects (temporal widening, attenuation pivots, SSRF literal forms, self-attested labels, on_error fail-open) plus 14 Highs. Any console/API/Cedar work built on top would be untrustworthy.

## Decision

Fix enforcement first (P0), in this order: capability closure → request/row trust → fail-closed evaluation → state integrity → adapter bounds → CLI/SDK honesty → corpus rigor → audit wiring → docs/specs. Add ZERO dependencies. Prefer fail-closed denials over clever handling; prefer explicit configuration over implicit defaults (tenants, destinations, effects); document residuals where the layer cannot enforce (DNS-rebinding, fetch redirects, free-text secrets).

## Consequences

- `delegate()` now REQUIRES tenants (breaking for internal callers — updated).
- `verifyReceipt` strict-by-default on missing expiry (breaking for legacy receipts — explicit opt-in).
- Logs go to stderr (stdout reserved for `--json` output).
- `on_error=allow` can never execute (dead flag, linted HIGH).
- Above-cap data crosses only on explicit destination grant.
