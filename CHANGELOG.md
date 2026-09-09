# Changelog

## 0.2.0 (2026-09-10) — hardening pass (ADR-0005)

Added: `RECOVERY_REQUIRED` + `UNKNOWN` states + invariant table + persistence classes; 14-check policy linter; `policy diff` / `trace-policy` / `diff-policy`; real `replay` effectively-once proof; per-command `--help`; full `doctor`; receipt `expires_at` (24h) + enforcement; identity validation; capability temporal/purpose attenuation; declassification model; `core/audit.ts` + `core/logger.ts` + `core/policy-provider.ts`; TS SDK real surface + Python SDK parity + contract tests; attack corpus 4→16 cases (L0–L6); bench-v0.2 (filter/full/concurrency/mem) + methodology + regression gate; Dockerfile/compose; expanded CI; 12 new docs (audit, dialect, assurance, limitations, IR, methodology, competitive, readiness, security/bench/conformance reports).

Fixed (U1–U7): approval fail-closed; UNION/JOIN/subquery/tautology DENY; egress deny-by-default; UUIDs + 64KB bounds + tool-name allowlist; identity injection; receipt expiry; stub honesty (`wrap`/console).

Security: 36/36 tests, 16/16 conformance, Python selftest, bench gate PASS (win32). See SECURITY_REVIEW.md, RELEASE_READINESS.md (evaluation-ready, NOT release-ready).

## 0.1.0 — initial enforcement primitive (state machine, policy, narrowing, receipts, adapters, CLI, bench, conformance, docs).
