# RELEASE_READINESS — v0.4 P0 (NOT a release; readiness assessment)

## v0.4 status (2026-09-10)

P0 closed all DEEP_DIVE Criticals (F01–F05) and Highs (F06–F19): attenuation closure, SSRF literals, row-label trust, fail-open neutralized, explicit egress, tautology generalization, state-integrity fixes, strict receipts, adapter bounds, CLI honesty, SDK surface, error-code corpus, per-transition audit. Evidence: 76/76 tests, 19/19 conformance (code-asserted), bench gate PASS. Verdict: **EVALUATION-READY, NOT RELEASE-READY** — P1 (concurrency, fuzz, failure-injection, API, DNS-SSRF) and P2/P3 (console, Cedar, K8s, release automation, external audit) remain. Details: `IMPLEMENTATION_PLAN.md`, `PLAN_JUDGEMENT_QA.md`.

--- v0.2 assessment follows (historical) ---

## Implemented / experimental / guaranteed / not guaranteed

- Implemented: pipeline, state machine (+2 states), policy eval/lint/diff/trace, narrowing+filter, classification, effects ledger (volatile), receipts+expiry, MCP/HTTP/PG/A2A gates, CLI parity (diff/trace/replay/doctor/help), TS+Python SDKs (experimental), audit schema + redacting logger, 36 tests, 16-case corpus, bench-v0.2, Dockerfile/compose, CI gates.
- Experimental: SDKs, `wrap`, sidecar/gateway packaging, durable store contract, OTel emission.
- Guaranteed: LIMITATIONS.md "Guaranteed" list (default-deny, I2 subset, flat filter, approval fail-closed, receipt integrity+expiry, attenuation, state integrity, SSRF bounds).
- Not guaranteed: LIMITATIONS.md remainder (nested leaks, durability, multi-dialect, Cedar import, console, exact-once).

## Attacks tested (16)

Basic-authz, export-denial, approval-bypass, unknown-principal, UNION/JOIN, tenant-escape, field-escalation, SECRET-egress, cross-purpose, SSRF-metadata, tool-identity, delegation-widening, replay-binding, receipt-forgery. See CONFORMANCE_REPORT.md.

## Measured overhead

Full-request p99 ~0.49ms (win32); signing dominates. See BENCHMARK_REPORT.md + `docs/benchmarks/baseline.json`.

## Production-ready integrations

Embedded TS library: EVALUATION-READY. MCP/HTTP/PG/A2A gates: EVALUATION-READY with bounds. Side effects with money/data-loss impact: NOT READY (needs durable ledger + network policy + HSM keys).

## Limitations remaining

36-item matrix: console skeleton, Cedar import, multi-dialect, nested filtering, durable ledger, SBOM/provenance automation, K8s manifests, browser E2E. See `docs/audits/COMPLETION_MATRIX.md`.

## Changed since v0.1

U1–U7 fixes, +2 states, linter 4→14 checks, diff/trace/replay/doctor/help, UUID+bounds, identity validation, receipt expiry, declassification model, audit+logger, provider abstraction, 26 new tests, 12 new conformance cases, bench-v0.2, 12 new docs, Dockerfile/compose, CI gates.

## v1.0 path

Durable ledger, recursive filtering, Cedar import, additional dialects/backends, advanced lint, browser-tested console, SBOM/provenance, failure-injection + fuzz corpus, external conformance runner, third-party audit.

## Gate (§156)

blocking=0 (U1–U7 fixed) · critical findings=0 residual (accepted risks documented) · core tests PASS · E2E (golden demo CLI) PASS · benchmark PASS · docs validation PASS (presence gate) · package validation PENDING (no publish; `npm run build` PASS). Verdict: **EVALUATION-READY, NOT RELEASE-READY** (console + durability + external audit pending — correctly per §151 DoD).
