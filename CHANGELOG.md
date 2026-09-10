# Changelog

## 0.4.0 (2026-09-10) — P0 enforcement integrity (DEEP_DIVE_AUDIT_V04 F01–F31)

Fixed Critical: temporal-widening gate, attenuation closure (resource/operation/scope/rate), SSRF literal-loopback forms, row-label trust (session = max(request, rows)), on_error fail-open neutralized (null-capability DENY). Fixed High: explicit egress allowlists, generalized OR-tautology detector, CANCELLED whitelist + RECEIVED→INVALID, classification allowlist (INVALID + audit), MCP content-hash idempotency + tenant/purpose validation, mandatory A2A tenants, doctor/CLI honesty + usage exit-2, TS adapter exports, conformance error-code assertion, per-transition audit events. Plus: strict receipt expiry, explicit rule.effects, strict policy shapes, credential-header deny, deterministic bench IDs, 6 stub specs → normative, staleness sweep, full Apache-2.0 LICENSE. Validation: 76/76 tests, 19/19 conformance, bench gate PASS.

## 0.3.0 (2026-09-10) — depth + durability tranche

Added: recursive response filtering (allowlist at every depth, arrays mapped, >32-deep stripped, `removed` paths); atomic effect-ledger snapshots (`save/loadLedgerFromFile`, engine `effectSnapshotPath`, `listUncommitted` recovery candidates); `core/config.ts` schema validation (field/problem/expected/correction) + `doctor` config check; conformance L2-04/L2-05 nested/array leak cases (18 total); bench large-policy (300 rules) + large-response (2000 rows) dims; Python `filter_rows` recursive parity; specs (`transformation` v0.3, `effect-lifecycle` v0.3).

Changed: LIMITATIONS nested/array leaks → Guaranteed; ledger VOLATILE → snapshot-assisted (still not full durability without a snapshot path).

## 0.2.0 (2026-09-10) — hardening pass (ADR-0005)

Added: `RECOVERY_REQUIRED` + `UNKNOWN` states + invariant table + persistence classes; 14-check policy linter; `policy diff` / `trace-policy` / `diff-policy`; real `replay` effectively-once proof; per-command `--help`; full `doctor`; receipt `expires_at` (24h) + enforcement; identity validation; capability temporal/purpose attenuation; declassification model; `core/audit.ts` + `core/logger.ts` + `core/policy-provider.ts`; TS SDK real surface + Python SDK parity + contract tests; attack corpus 4→16 cases (L0–L6); bench-v0.2 (filter/full/concurrency/mem) + methodology + regression gate; Dockerfile/compose; expanded CI; 12 new docs (audit, dialect, assurance, limitations, IR, methodology, competitive, readiness, security/bench/conformance reports).

Fixed (U1–U7): approval fail-closed; UNION/JOIN/subquery/tautology DENY; egress deny-by-default; UUIDs + 64KB bounds + tool-name allowlist; identity injection; receipt expiry; stub honesty (`wrap`/console).

Security: 36/36 tests, 16/16 conformance (v0.2 counts; see 0.4.0 entry for current), Python selftest, bench gate PASS (win32). See SECURITY_REVIEW.md, RELEASE_READINESS.md (evaluation-ready, NOT release-ready).

## 0.1.0 — initial enforcement primitive (state machine, policy, narrowing, receipts, adapters, CLI, bench, conformance, docs).
