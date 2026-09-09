# POST_V0_1_AUDIT — Agent Enforcement Boundary

Date: 2026-09-10 · Baseline: v0.1.0 (`f6be898`) · Auditor: autonomous completion agent (Phase A)

Method: full repo read (42 TS files + specs + docs + CI), `TODO|FIXME|HACK|stub|placeholder|mock|fake|throw new Error` sweep, CLI/spec/test cross-check, claim-vs-implementation verification.

## 1. Implemented (real, tested)

- Deterministic policy engine (`core/policy.ts`): JSON policy, forbid-wins, default-deny (I1), explicit fail-closed/fail-open switch (I8), `validate/lint/explain/simulate/test`. Covered by 10 unit + 2 policy + 4 conformance tests.
- State machine (`core/state-machine.ts` + `spec/state-machine.md`): 11 happy-path states + 10 terminal failures, runtime `assertTransition`, illegal-transition tests (DENIED→EXECUTING, RECEIVED→COMMITTED, EXECUTING→COMMITTED).
- SQL narrowing (`core/transform.ts`): simple `SELECT … FROM … [WHERE] [LIMIT]` parser, `*`→allowed-fields, `LIMIT=min(req,max)`, tenant predicate ANDed, non-simple expressions DENY (fail-closed, I2). Response `filterRows` strips disallowed keys (I4 support).
- Classification (`core/classification.ts`): PUBLIC<INTERNAL<CONFIDENTIAL<RESTRICTED<SECRET, `lte/maxLabel/propagate/sinkAllowed`.
- Info-flow (`core/info-flow.ts`): session taint set + lineage, conservative max-propagation.
- Effects (`core/effects.ts`): authorize→reserve→execute→verify→commit with `EffectLedger` idempotency map (effectively-once, no exact-once claim).
- Receipts (`core/receipts.ts`): canonical JSON + SHA-256 + Ed25519, kid, `sign/verify`, tamper test (I6).
- Engine (`core/engine.ts`): full pipeline RECEIVED→…→RECEIPTED, egress check, READ fast-path still traverses COMMITTING/COMMITTED for audit uniformity, receipt binding.
- Adapters: `postgres` (narrow/filter/explain), `http` (SSRF metadata + private-range guard, method allowlist), `mcp` (tool→request mapping + idempotency key), `a2a` (attenuation gate I3).
- CLI (12 entry points): init/run/simulate/explain/inspect/scan/replay/verify/benchmark/doctor/wrap + `policy validate/lint/test`. Stable exit codes (0/1/2/3/4/5/6/99), `--json` dual output.
- SDK shims: TS re-exports (evaluate/narrow/filter), Python canonical/sha/attenuation helpers.
- Bench (`benchmark/run.ts`): policy/transform/receipt p50/p95/p99 via `performance.now`, JSON methodology block.
- Conformance (`conformance/run.ts`): 4 cases (allow/deny/narrow/filter).
- Specs (12 files) + ADRs 0001–0004 + ARCHITECTURE + THREAT_MODEL + comparisons/overview + trust-boundaries.
- OSS: Apache-2.0, CONTRIBUTING/GOVERNANCE/CoC/SECURITY/ROADMAP/CHANGELOG, CI (lint+test+policy+conformance).

## 2. Partial (works but below autonomous bar)

| Area | State | Gap |
|---|---|---|
| State machine | IMPLEMENTED | Missing `RECOVERY_REQUIRED`, `UNKNOWN` terminal states required by §8; no per-state invariant table (entry data/allowed/forbidden/retry/timeout/recovery/telemetry); no persistence classification (volatile/durable/reconstructable/authoritative); no concurrency tests; no property/fuzz transition tests |
| Policy linter | IMPLEMENTED | Only 4 checks (fail-open, wildcard-permit, global-forbid info, shadowing). Missing: unreachable/conflict/privilege-widening/unbounded-scope/unsafe-destination/classification-inconsistency/impossible-condition/missing-default/dangerous-delegation ( §13, 8/12 missing) |
| Policy simulator | IMPLEMENTING | `simulate/explain` exist but no `diff-policy`, `trace-policy`; simulator output lacks effective-capability/transformations/data-restrictions/approval/effect-restrictions block (§14) |
| Policy regression | IMPLEMENTING | `policy test` supports pos/neg but no boundary/fuzz/regression tagging, no CI gate doc |
| Capability | IMPLEMENTED | Attenuation covers fields/classification/max_rows/destinations only. Missing: time-bounds, delegation lineage, approval/evidence enforcement, purpose narrowing check |
| Identity | IMPLEMENTING | `resolveIdentity` + cross-tenant `checkDelegation` exist; missing: input validation (empty/oversize/control-chars), explicit propagation doc, impersonation rules, tool/resource/delegate separation enforcement |
| Data plane | IMPLEMENTED | Single-dialect simple-SELECT subset; WHERE clause passed through unchecked (UNION/JOIN/sub-SELECT/OR-tautology risk — tenant AND does not neutralize UNION exfil); no dialect-strategy doc; no adapter contract (`authorize/transform/execute/classify/filter/receipt`) |
| Info-flow | IMPLEMENTING | Taint set only; no source/origin/derived/destination/sink graph, no declassification model (who/why/what/approval/expiry/evidence), no sink-constraint table |
| Effects | IMPLEMENTING | In-memory ledger only (lost on restart); no timeout/retry/uncertain-state/reconciliation paths; no `RECOVERY_REQUIRED` emission |
| Receipts | IMPLEMENTED | No expiration, no replay-window doc, no chain/linkage, no rotation tooling beyond kid string |
| MCP | IMPLEMENTING | No malicious-description/substitution/unexpected-server/untrusted-output handling; output filtering is empty-rows passthrough |
| HTTP | IMPLEMENTING | SSRF + method gate only; missing header/body policy, credential isolation/redaction, proxy-vs-embedded guarantee doc |
| A2A | IMPLEMENTING | Attenuation gate only; missing identity propagation, policy inheritance, receipt linkage, multi-agent tests |
| CLI | IMPLEMENTING | `wrap` is a stub message; `replay` informational only; missing `policy diff`, `trace-policy`; `--help` is single global block, not per-command; `doctor` checks only 3 items (no policy/connectivity/adapter/signing/telemetry) |
| SDKs | STUB | TS 4-line re-export; Python 3 helpers. Missing: capabilities/policies/simulation/enforcement/receipts/verification/adapter integration, contract tests |
| Observability | MISSING | No OTel spans, no structured logger, no audit-event schema (authz/denial/transform/filter/effect/approval/delegation/policy-change/receipt/violation) |
| Benchmarks | IMPLEMENTING | 3 micro-dims only; missing cold/warm, policy+transform, policy+filter, full-request, concurrency, large-response/policy/capability-graph; no hardware/commit/methodology artifact; no regression gate |
| Conformance/bench ecosystem | IMPLEMENTING | 4 cases vs required L0–L6 levels; no versioned external-runner, no machine-readable output |
| Console | STUB | `console/` is package.json + README only; no implementation, no browser E2E |
| Supply chain | MISSING | No Dockerfile/compose, no SBOM/provenance, no secret/license scan, no signed artifacts |
| Docs | IMPLEMENTING | 12 specs thin (transformation spec is 1 line); missing QUICKSTART/SECURITY-MODEL/STATE-MACHINE/DATA-PLANE/EFFECT-PLANE/RECEIPT/IDENTITY/DELEGATION/ADAPTERS/DEPLOYMENT/OPERATIONS/TROUBLESHOOTING/API/SDK/CLI/INTEGRATIONS full passes; no DEPLOYMENT_ASSURANCE matrix; no LIMITATIONS list; no INCIDENT_RESPONSE; no benchmark publication dir |
| Empty scaffold dirs | STUB | `capability/ state/ policy/ identity/ information-flow/ data-plane/ effects/ research/ receipts/` exist but empty — misleading; either populate or remove |

## 3. Missing (required, not present)

Cedar/OPA/CEL provider abstraction (§12); capability versioning/serialization/compat doc; query-narrowing correctness proofs; declassification flow; approval binding enforcement in engine (REQUIRE_APPROVAL currently returns decision but engine does not block execution — **unsafe**: engine treats REQUIRE_APPROVAL as non-DENY and proceeds); response-filter leak tests (nested/array/error/metadata/stack); egress destination identity registry; effect timeout/recovery; receipt expiration/replay; audit events; OTel; attack corpus (20 cats); fuzzing; property tests; mutation; chaos/failure injection; perf regression gate; container/K8s path; release pipeline (SBOM/provenance/digest); health/doctor full; config schema validation; migration tooling; API server (`POST /authorize…`); browser E2E; a11y/responsive QA.

## 4. Unsafe / must-fix before release (priority order)

1. **U1 — Approval bypass**: `engine.execute` only throws on `DENY`; `REQUIRE_APPROVAL`/`REQUIRE_STEP_UP` fall through to TRANSFORMED→EXECUTING. Fix: fail-closed on any non-ALLOW/TRANSFORM unless explicit approval token path exists. Add test.
2. **U2 — WHERE-clause smuggling**: `parseSelect` regex captures arbitrary WHERE including `UNION SELECT`, sub-`SELECT`, `JOIN`, `;` already rejected but `UNION`/`JOIN`/`(`-subquery not rejected. Tenant AND does not neutralize UNION exfil. Fix: denylist UNION/JOIN/sub-SELECT/comment/OR-tautology/function-call patterns → TRANSFORMATION_ERROR. Add tests.
3. **U3 — Egress check order**: egress enforced after filtering but `sinkMax` defaults to INTERNAL and capability egress allowlist is `undefined` (built capability sets `allowed_destinations: undefined`), so condition `!sinkAllowed && dest && !includes` can pass when allowlist undefined. Intent is deny-by-default; make explicit: if data > sinkMax → DENY regardless of allowlist unless explicitly permitted. Add tests.
4. **U4 — MCP/HTTP untrusted I/O**: adapters accept arbitrary tool/URL/args with no size bounds, no output filtering, `Math.random` + `Date.now` IDs (not UUID, collision-prone). Fix: UUIDs, size limits, output filter hook.
5. **U5 — Ledger volatility**: in-memory only; document as volatile + add durable interface + recovery-required path; never claim durability.
6. **U6 — Receipt without expiry**: timestamp issued but never validated; add `expires_at` + verification window + rotation doc.
7. **U7 — Identity injection**: no validation of `principal.id` (empty, 10KB, control chars, path traversal into logs). Fix: strict validator + redaction.
8. **U8 — `wrap`/`replay` stub language**: CLI prints topology excuse; must either implement or label EXPERIMENTAL (no false features §106).

## 5. Misleading / over-claimed (fix wording, not just code)

- README "AST-aware" — true for field/table/limit/tenant but WHERE is string-passthrough; qualify as "parser-gated simple-SELECT subset; WHERE restricted, UNION/JOIN/subquery denied".
- "MCP/HTTP/Postgres/A2A adapters" — present as thin gates, not full interceptions; mark maturity per adapter.
- "SDK stubs" — correctly labeled stubs in report; keep EXPERIMENTAL banners in package READMEs until contract tests pass.
- Empty dirs (`capability/` etc.) imply subsystems that don't exist; remove or add README pointers to `core/`.
- `spec/transformation.md` 1-line; expand or mark DRAFT.

## 6. Deferred / out-of-scope (justify, don't silently drop)

- K8s operator (§68): document deployment path (embedded/sidecar/gateway/host) instead — correct non-goal.
- Full Cedar/Rego/CEL engines: provider abstraction + JSON-native default is the right v0.2 scope; do not vendor full engines.
- Universal SQL: single-dialect subset + explicit UNSUPPORTED list is correct; expand only with correctness tests.
- SSO/clustering/multi-DB adapters: post-v1 research; keep adapter contract stable instead.

## 7. Recommended action (autonomous order)

1. Fix U1–U4 + tests (this pass). 2. State-machine completion (RECOVERY_REQUIRED/UNKNOWN + invariants doc + persistence classification). 3. Policy linter + diff/trace + simulator output. 4. Transform hardening + dialect doc. 5. Audit events + structured logging + redaction. 6. Attack corpus L0–L6 + property/fuzz seeds. 7. Benchmark methodology + regression gate. 8. SDK real implementations + contract tests. 9. CLI parity (`diff-policy`, `trace-policy`, per-command help, doctor full). 10. Supply chain (Dockerfile/compose, SBOM script, secret scan). 11. Docs completion + DEPLOYMENT_ASSURANCE + LIMITATIONS + INCIDENT_RESPONSE. 12. Console: keep skeleton but make honest + add forensic static demo page (no fake live data). 13. Release readiness + benchmark/security/conformance reports.
