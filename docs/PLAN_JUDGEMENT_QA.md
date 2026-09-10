# PLAN JUDGEMENT + QA DOCUMENT (finalised — adversarial review of the plan itself)

## 1. Judgement: is this plan the right plan?

**Verdict: YES for P0, CONDITIONAL for P1 order.** Challenge record:
- *Why fix before console/API?* Enforcement bypasses (F01–F05) make every surface feature untrustworthy. Correct order. Uphold.
- *Could P0 be smaller?* Cut candidates were DNS-resolution SSRF and fetch-hook enforcement — correctly EXCLUDED (no fetch layer exists; blocking literals + documenting residual is the honest max). Uphold the cut.
- *Biggest plan risk:* F04 row-labeling relies on future adapter cooperation; P0 plumbs + defaults safely, but real deployments stay request-label-only until P1 adapter work. Accepted, documented as conditional guarantee.
- *Kill criteria (stop and replan):* any P0 fix breaks ≥3 existing suites (design wrong) · a bypass survives its fix test (model wrong) · snapshot/lockfile supply-chain alert on new deps (we add ZERO deps — mandated).
- *What would invalidate the thesis:* a sound argument that resource-aware narrowing is subsumed by native DB RLS + gateway policy with less complexity. Standing answer: boundary composes with RLS (defense in depth) and adds cross-resource concerns (egress, effects, evidence) RLS cannot express. Revisit at P3.

## 2. QA strategy (binding on all tranches)

- Pyramid per work item: unit (branch) + integration (engine path) + corpus case (adversarial) + doc/spec line. No item merges without all four.
- Negative-proof rule: every deny-path test must ALSO prove it fails without the fix (mutation check by reasoning; P1 adds real mutation testing).
- Conformance integrity: deny cases assert `BoundaryError.code ∈ wantCodes` (V04-13) — false-PASS is treated as a P0-class defect.
- Gates (§156, CI-enforced): `tsc` strict · 100% suite green · conformance green · policy tests green · bench p99 gates · Python selftest · `git diff --check` · doc-presence · counts fresh (a `STALE` count is a defect).
- Release criteria (P3): clean-room install→demo→verify by a stranger using only README/QUICKSTART · third-party audit with zero Critical/High open · frozen specs + compat tests.
- Residual risks accepted into P1: DNS-rebinding SSRF · free-text secrets in values · snapshot post-commit window · no concurrency/fuzz coverage yet · console absent. All listed in LIMITATIONS, none silent.
