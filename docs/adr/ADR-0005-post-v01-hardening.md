# ADR-0005: Post-v0.1 hardening scope — fail-closed approvals, parser-gated SQL, explicit states

Status: accepted. Date: 2026-09-10. Supersedes: nothing; amends ADR-0003/ADR-0004.

## Context

Post-v0.1 audit (`docs/audits/POST_V0_1_AUDIT.md`) found v0.1 baseline real but 8 must-fix items (U1–U8).
Architecture revalidation asked: simplest correct design? invariants preserved? vendor-neutral? scalable/embeddable/operable/testable? hidden coupling?
Answers: pipeline separation (decision/enforcement/execution/effect/evidence/telemetry) holds; JSON-native policy (ADR-0002) remains correct for local-first; state machine needs 2 missing terminal states; SQL subset needs explicit denylist + dialect doc; approval path needs fail-closed semantics; adapters need bounds + UUIDs; ledger stays in-memory but must be labeled volatile with durable interface.

## Decision

1. Engine fail-closed on `REQUIRE_APPROVAL`/`REQUIRE_STEP_UP` (U1): only `ALLOW`/`TRANSFORM` proceed; approval-token path is future work, never implicit.
2. Add `RECOVERY_REQUIRED` + `UNKNOWN` terminal states (§8); document per-state invariants + persistence classes (volatile/durable/reconstructable/authoritative) in `spec/state-machine.md`.
3. Harden `parseSelect`/`narrowSelect` with UNION/JOIN/sub-SELECT/comment/function denylist (U2); publish dialect strategy (`docs/architecture/sql-dialect.md`); WHERE remains restricted passthrough ANDed with tenant predicate.
4. Egress deny-by-default (U3): data > sink cap → DENY unless explicit destination permit; capability egress allowlist semantics documented.
5. Adapters: UUID action/effect IDs, 64KB arg/URL/body bounds, MCP tool-name allowlist pattern, HTTP header/body policy + credential redaction, untrusted-output filter hook (U4).
6. Identity validation: non-empty ≤256 chars, no control chars; delegation chain preserved; cross-tenant requires trusted flag (U7).
7. Receipts: add `expires_at` (24h default) + verification window; rotation via kid; no chain yet (documented limitation) (U6).
8. CLI honesty (U8): `wrap`/`replay` labeled experimental with real guidance; add `policy diff` + `trace-policy`; per-command help; full `doctor`.
9. Observability: new `core/audit.ts` (stable event schema) + `core/logger.ts` (structured, redacting); OTel mapping documented, no mandatory telemetry.
10. Keep empty scaffold dirs? Remove misleading empties: add README pointers to `core/` OR delete in v0.2 (this pass adds pointers; deletion deferred to avoid breaking imports).

## Alternatives considered

- Approval-token passthrough now: rejected — binds approval to (action/resource/args/identity/policy/expiry) correctly requires token schema + replay protection; ship fail-closed first.
- Full SQL parser (pg-query-emscripten): rejected for v0.2 — native/WASM weight vs subset+DENY; revisit with correctness tests.
- Vendoring Cedar/Rego: rejected for v0.2 — provider abstraction (`core/policy-provider.ts`) first, import later.

## Consequences

- `core/types.ts`: +2 states, receipt `expires_at`, audit event types.
- `spec/state-machine.md`, `spec/transformation.md`, `spec/*`: normative updates; migration: old receipts verify (no expiry → warn, not fail); old policies unchanged (additive linter findings only).
- Tests: +approval-bypass, +UNION/JOIN/subquery rejection, +egress, +identity, +attenuation-time, +property/fuzz seeds, +attack corpus L0–L6 expansion.
- Docs: dialect strategy, deployment assurance, limitations, incident response (this pass).
