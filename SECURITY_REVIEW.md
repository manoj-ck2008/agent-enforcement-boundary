# SECURITY_REVIEW — v0.2 hardening (adversarial self-audit, 2026-09-10)

Method: independent re-read of engine/policy/transform/adapters/receipts as attacker (malicious agent, user, tool, MCP server, delegate, stolen credential, network). 16-case conformance + 36 unit/hardening tests + manual bypass attempts.

## Findings fixed this pass

1. Approval bypass (Critical) → fail-closed; test `REQUIRE_APPROVAL does not execute`. No token path yet — explicit non-goal, documented.
2. UNION/JOIN/subquery/OR-tautology smuggling (Critical) → denylist + tests; dialect doc.
3. Egress allowlist-undefined pass-through (High) → deny-by-default; SECRET→external test.
4. `Math.random`/`Date.now` IDs + unbounded args (Medium) → UUIDs + 64KB bounds + tool-name allowlist.
5. Identity injection (Medium) → strict validator (256-char, charset, control-char, tenant checks).
6. Receipt without expiry (Medium) → 24h `expires_at` + enforcement + rotation via kid.
7. `wrap`/`replay` stub language (Low/Integrity) → experimental labels + real replay proof.

## Residual risks (accepted, documented in LIMITATIONS.md)

- Nested/array/error/metadata leaks (filter is top-level only) — RISK: medium; MITIGATION: flat allowlist + redaction; PLAN: recursive filter v0.3.
- Volatile ledger (restart breaks idempotency) — RISK: high for side effects; MITIGATION: DurableEffectStore contract + runbook; PLAN: SQLite/PG store v0.3.
- No Cedar/Rego import; single-dialect SQL; console skeleton; no SBOM/provenance automation (CI checks docs presence only).
- OTel spans not emitted (mapping documented, no vendor); audit events constructed but not persisted centrally.

## Verification

- `npm test` 76/76; conformance 19/19 (error-code asserted); policy test 2/2; Python selftest PASS; benchmark gate (policy/transform p99 <1ms, full <5ms) PASS on win32/Node24.
- Forgery/tamper/replay/SSRF/delegation-widening/tenant-escape all denied in corpus.
- No secrets in repo (`git diff --check` + manual keys-file review; `.boundary-keys.json` is gitignored local dev key).

Verdict: v0.2 hardening ACCEPTABLE for local/embedded evaluation; NOT production for external side effects without durable ledger + network policy (see DEPLOYMENT_ASSURANCE).
