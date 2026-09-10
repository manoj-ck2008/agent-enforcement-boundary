# MASTER SPEC LIST — every normative source, status, version (2026-09-10)

Status: NORMATIVE (RFC-2119, versioned) · DRAFT (normative intent, incomplete) · STUB (title only) · MISSING.

## Canonical specs (`spec/`)

| Spec | Status | Ver | Governs | Gap → plan |
|---|---|---|---|---|
| `capability-contract.md` | NORMATIVE | 0.1.0 | closed-world capability + attenuation | needs resource/operation/rate narrowing + egress/effects fields → V04-01/V04-05 |
| `policy-semantics.md` | NORMATIVE | 0.1.0 | default-deny, forbid-wins, pure `when` | needs explicit effects + egress rule fields → V04-05 |
| `state-machine.md` | NORMATIVE | 0.2.0 | 13 states, invariant table, persistence classes | needs CANCELLED scope + RECEIVED→INVALID → V04-07 |
| `transformation.md` | NORMATIVE | 0.3.0 | simple-select-v1 + recursive filter | needs generalized tautology rule → V04-06 |
| `effect-lifecycle.md` | NORMATIVE | 0.3.0 | stages, snapshot, recovery candidates | needs uncertain-wiring note → V04-15 |
| `receipt-format.md` | NORMATIVE | v1 | Ed25519 + expiry, no chain | needs strict-expiry rule → V04-08 |
| `data-classification.md` | STUB | — | ordering only | full hierarchy/inheritance/sink/declass spec → V04-16 |
| `information-flow.md` | STUB | — | taint only | graph + declassify-record semantics → V04-16 |
| `delegation.md` | STUB | — | none | lineage/expiry/tenant normative → V04-16 |
| `authorization.md` | STUB | — | none | decision lattice + null-capability rule → V04-16 |
| `adapter-protocol.md` | STUB | — | none | per-adapter bounds/contract → V04-16 |
| `conformance.md` | STUB | — | circular (points at runner) | L0–L6 levels + error-code rule → V04-16 |

## Required but missing (no file at all)

`API` (OpenAPI + POST /authorize…) · `OPERATIONS` (runbook beyond doctor/IR) · `TROUBLESHOOTING` · `SDK.md` · `CLI.md` · `INTEGRATIONS` (LangGraph/PydanticAI guides) · `SECURITY-MODEL` (dedicated; only threat+limitations exist) → P1/P2.

## Rule

`spec/README.md` mandates RFC-2119 keywords; STUBs violate it. P0 expands all six stubs to DRAFT-minimum; nothing stays a STUB. MISSING docs are scheduled, not silently dropped.
