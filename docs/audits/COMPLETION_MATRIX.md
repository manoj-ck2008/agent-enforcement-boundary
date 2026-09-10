# COMPLETION_MATRIX — live tracker (autonomous completion)

> Status scale: NOT STARTED · DESIGNED · IMPLEMENTING · IMPLEMENTED · HARDENING · VALIDATED · RELEASE READY. Updated 2026-09-10 (post-v0.1 audit).

> v0.4 CORRECTION (2026-09-10): rows below still describe v0.1 except State persistence / Response filtering / Effect lifecycle / Ops (updated v0.3). True v0.3 state: tests 50/50, corpus 19/19 (L0–L6), bench-v0.3 (7 dims + CI p99 gates), linter 14 checks, `policy diff`/`trace-policy`/real `replay`/per-command help/full `doctor`, TS+Python SDKs experimental-real + contract tests, `core/audit.ts`+`logger.ts` (schema present, emission unwired), Dockerfile/compose present, snapshot-assisted ledger. See `DEEP_DIVE_AUDIT_V04.md` for the verified delta. Full row refresh scheduled in V04-16.

| Subsystem | Status | Impl % | Tests | Security review | Benchmark | Docs | UI | Known gaps | Blocking issues | Acceptance criteria |
|---|---|---|---|---|---|---|---|---|---|---|
| Core engine pipeline | IMPLEMENTED | 80 | 10 unit + e2e pass | partial (U1,U3 open) | micro only | ARCH + specs thin | n/a | approval binding, egress order | U1,U3 | deterministic + typed + transition-safe + failure-tested |
| State machine | IMPLEMENTED | 70 | illegal-transition tests | partial | n/a | spec + ADR-0003 | n/a | RECOVERY_REQUIRED/UNKNOWN missing; no invariant table; no persistence classes | §8 states | exhaustive + property + fuzz transition tests |
| State persistence | IMPLEMENTING | 55 | snapshot round-trip + corrupt-fails-closed + restart-bind tests | snapshot boot fails closed | — | effect-lifecycle spec v0.3 | n/a | retries/timeouts auto-reconciliation still manual via listUncommitted | snapshot window (post-commit write fail) | doc + snapshot + recovery candidates |
| Concurrency | NOT STARTED | 10 | none | — | — | none | n/a | simultaneous action/effect/capability, policy-update-during-request, crash-during-commit | race/TOCTOU/double-execution | explicit concurrency tests |
| Policy eval/versioning | IMPLEMENTED | 75 | policy test 2/2 | forbid-wins ok | p50 measured | policy-semantics spec | n/a | versioning/rollback/drift; Cedar/OPA/CEL abstraction missing | provider abstraction | versioned + hashable + testable + simulatable + explainable |
| Policy linter | IMPLEMENTED | 35 | none | — | — | none | n/a | 8/12 checks missing | §13 | error/warn/info + location/reason/impact/remediation |
| Policy simulator | IMPLEMENTING | 50 | manual | — | — | none | n/a | missing diff/trace; output lacks capability/transform/restriction block | `diff-policy,explain,trace-policy` | deterministic simulate + explain |
| Policy regression | IMPLEMENTING | 50 | 2 cases | — | — | none | n/a | no boundary/fuzz/regression tags | `policy test` gate | pos/neg/boundary/fuzz/regression in CI |
| Capability model | IMPLEMENTED | 70 | attenuation test | partial | — | capability-contract spec | n/a | time/delegation/approval/evidence; versioning/compat | normative schema | schema + validation + serialization + versioning |
| Attenuation | IMPLEMENTED | 65 | 1 test | partial | — | delegation spec | n/a | purpose/time narrowing unchecked | invariant test | child⊆parent executable property |
| Delegation (A2A) | IMPLEMENTING | 40 | 1 test | partial | — | delegation spec | n/a | lineage/purpose/expiry/receipt-linkage | confused-deputy tests | origin/delegator/delegate/lineage/attenuation/purpose/expiry/receipt |
| Identity | IMPLEMENTING | 50 | none | U7 open | — | trust-boundaries | n/a | validation, propagation, impersonation rules | input validation | human/agent/app/service/tool/resource/delegate separated |
| Data plane (narrow/filter) | IMPLEMENTED | 60 | narrow/filter tests | U2 open | transform µbench | transformation spec (1-line) | n/a | WHERE smuggling (UNION/JOIN/subquery); dialect doc; adapter contract | U2 + dialect strategy | field/row/tenant + unsupported→DENY (never best-effort) |
| SQL dialects | DESIGNED | 20 | 1 reject test | — | — | none | n/a | supported/unsupported/guarantees/unsafe-patterns undocumented | dialect doc | explicit per-dialect guarantees |
| DB adapters (PG) | IMPLEMENTING | 50 | indirect | — | — | adapter-protocol spec | n/a | authorize/transform/execute/classify/filter/receipt per adapter; HTTP/REST/GraphQL/object/KV future | adapter contract | each adapter: authorize/transform/execute/classify/filter/receipt |
| Information flow | IMPLEMENTING | 40 | none | — | — | info-flow spec | n/a | graph (source→sink), taint/label propagation, declassification model | declass policy | track movement; never claim non-interference |
| Classification | IMPLEMENTED | 80 | indirect | ok | — | data-classification spec | n/a | inheritance/override semantics thin | — | ordering/inheritance/propagation/declass/sink/override |
| Response filtering | HARDENING | 85 | recursive nested/array/depth tests + L2-04/L2-05 corpus | reviewed (fail-closed depth strip) | 2000-row filter dim | transformation spec v0.3 | n/a | free-text secrets inside string values not scanned | none blocking | filter before model-context; leak tests |
| Egress control | IMPLEMENTING | 45 | none | U3 open | — | none | n/a | destination identity registry; classification×principal×purpose×time matrix | U3 | policy-restricted destinations |
| Effect lifecycle | HARDENING | 75 | idempotency + snapshot + recovery-candidate tests | snapshot boot fails closed | full-request dim | effect-lifecycle spec v0.3 | n/a | retries/timeouts/reconciliation manual (runbook) | durable store for prod | authorize/reserve/execute/verify/commit/receipt |
| Effect exactness | DESIGNED | 40 | 1 test | — | — | effect spec | n/a | at-most/at-least/idempotent/effectively-once/fenced per effect | classify guarantees | no casual exactly-once claim |
| Failure recovery | DESIGNED | 15 | none | — | — | none | n/a | timeout/receipt-fail/disconnect/crash/stale-policy paths | recovery tests | all critical paths tested |
| Receipts (signed) | IMPLEMENTED | 70 | forgery test | partial | sign µbench | receipt-format spec | n/a | expiry/replay/chain/rotation/verify CLI adversarial corpus | U6 | canonical/hash/sig/kid/rotation/verify/ts/expiry/replay/chain |
| Crypto policy | IMPLEMENTED | 70 | sign/verify | ok (Ed25519+SHA-256 std) | — | receipt spec | n/a | key storage/rotation/failure doc | doc | standard primitives + rationale |
| MCP adapter | IMPLEMENTING | 45 | none | U4 open | — | adapter spec | n/a | poison/substitution/unexpected-server/untrusted-output/conn-failure | adversarial tests | intercept + identity + capability + policy + filter + receipt + events |
| A2A adapter | IMPLEMENTING | 35 | 1 test | — | — | delegation spec | n/a | propagation/attenuation/inheritance/authz/linkage | multi-agent tests | full §36 list |
| HTTP adapter | IMPLEMENTING | 55 | none | U4 open | — | adapter spec | n/a | method/header/body/response/SSRF/credential/receipt; proxy-vs-embedded | header/body policy | full §37 list |
| CLI | IMPLEMENTING | 65 | manual | U8 open | bench cmd | none | n/a | diff/trace missing; wrap/replay stubs; per-command help; doctor thin | parity | human+JSON + exit codes + --help + errors |
| Python SDK | STUB | 15 | none | — | — | docstring | n/a | enforcement/simulation/receipts/verify/adapters | real impl + contract tests | usable capabilities/policies/sim/enforce/receipts/verify |
| TS SDK | STUB | 15 | none | — | — | none | n/a | same | real impl + contract tests | same |
| Console UI | STUB | 5 | none | — | — | README skeleton | skeleton | all 13 areas; forensics timeline; policy explainer; data-flow graph; effect timeline; benchmarks; a11y/perf/E2E/theme/responsive | honest scope | forensic + operational; no chatbot aesthetics; no fake data |
| Observability (OTel) | NOT STARTED | 5 | none | — | — | spec line | n/a | trace fields; no sensitive leak | spans + audit schema | trace+request+principal+capability+resource+policy+decision+state+effect+receipt |
| Logging | NOT STARTED | 10 | none | redaction untested | — | none | n/a | structured+severity+ts+ids+component+event; no content dump | redaction tests | never dump unrestricted bodies |
| Audit events | NOT STARTED | 5 | none | — | — | none | n/a | 10 event types machine-readable | schema + emission | stable schema |
| Attack corpus | NOT STARTED | 10 | 4 conformance | — | — | none | n/a | 20 categories (§57) | corpus + regression policy | each vuln → repro+test+fix+regression+note |
| Fuzzing | NOT STARTED | 5 | 1 reject | — | — | none | n/a | 10 surfaces; budgets; minimized repros | harness + seeds | parser/policy/normalizer/transform/MCP/HTTP/receipt/state/ser |
| Property tests | IMPLEMENTING | 25 | 3 invariants inline | — | — | none | n/a | 6 invariants executable | harness | attenuation/narrow/filter/no-unauth-effects/no-invalid-transitions/receipt-forgery |
| Benchmarks (perf) | IMPLEMENTING | 35 | smoke | — | p50/p95/p99 3 dims | none | n/a | 10 dims + cpu/mem + methodology + regression gate | BENCHMARK_REPORT | cold/warm/policy/transform/filter/receipt/full/concurrency/large-* |
| Chaos/failure | NOT STARTED | 5 | none | — | — | none | n/a | 10 injections | recovery verification | network/db/policy/signer/timeout/crash/partial/dup/stale/concurrent |
| Supply chain | NOT STARTED | 5 | none | — | — | none | n/a | dep/SBOM/provenance/signed-artifact/secret/license scans | pipeline | lockfiles + SBOM + provenance + scans |
| Container/K8s | NOT STARTED | 0 | none | — | — | none | n/a | Dockerfile/compose/health/ready/live; K8s path doc (no operator) | images | unprivileged + health checks |
| CI | IMPLEMENTED | 60 | lint/test/policy/conf | — | — | ci.yml | n/a | missing security/fuzz/build/package/E2E/bench-smoke/doc-validation | expand matrix | install/lint/format/typecheck/unit/integration/policy/security/build/package/E2E/bench/docs |
| Release pipeline | NOT STARTED | 10 | none | — | — | CHANGELOG | n/a | version/changelog/SBOM/provenance/verify/digest/notes | automation | repeatable releases |
| Docs system | IMPLEMENTING | 45 | manual link check | — | — | partial | n/a | 19 required docs; what/why/how/guarantees/limits/examples/failures/assumptions per subsystem; MUST/SHOULD normative pass | completion pass | coherent system, no code-restatement |
| Examples + golden demo | IMPLEMENTING | 50 | demo policy/tests | — | — | examples/demo | n/a | 5 examples; golden demo reproducible local-only | demo QA | unauthorized-query → narrow+filter+egress+receipt |
| Bench ecosystem | IMPLEMENTING | 30 | 4 cases | — | — | conformance spec | n/a | install/run independently; external impls; machine+human output; versioned cases; L0–L6 | version runner | neutral benchmark, not self-proof |
| Governance | IMPLEMENTED | 80 | — | — | — | LICENSE/CONTRIB/GOV/CoC/SECURITY | n/a | consistency check; DCO/CLA; templates (bug/feature/security/RFC/bench/integration) | templates | transparent process |
| Ops (deploy/migrate/config/health) | IMPLEMENTING | 45 | config validation tests + doctor config check | config boot fails closed | — | QUICKSTART + SUPPLY_CHAIN | n/a | migration tooling; drift detection; env separation | none blocking | fail-early validation with field/problem/expected/correction |

**Release gate (Phase 152/156)**: blocking=U1–U8 + §151 DoD checkboxes; warnings only if documented/non-blocking/understood. v0.1 verdict was NOT RELEASE READY. v0.4 re-gate: P0 findings F01–F31 in `DEEP_DIVE_AUDIT_V04.md`; verdict after P0 in `RELEASE_READINESS.md`.
