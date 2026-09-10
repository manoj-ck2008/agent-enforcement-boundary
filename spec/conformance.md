# Conformance (normative)

Version: 0.4.0. Runner: `conformance/run.ts` (`--json` for machine output). 19 cases, levels L0–L6.

## Levels

- **L0 basic-authz**: legitimate allow · export deny · approval-required blocked · unknown principal denied.
- **L1 request-transform**: `SELECT *` narrowed · UNION/JOIN denied · tenant predicate present.
- **L2 response-filter + egress**: flat/nested/array leaks stripped · SECRET→external denied (DataPolicyError) · cross-purpose denied.
- **L3 transport**: metadata SSRF denied · unsafe tool identity denied.
- **L4 delegation**: widening denied (attenuation + tenant gate).
- **L5 effect-safety**: read replay binds · write replay binds same effect, no duplicate commit.
- **L6 evidence**: receipt forgery fails verification.

## Rigor rules

1. Every `want: deny` case MUST declare `wantCodes` (`BoundaryError.code` set). A throw with an unexpected code is FAIL — any-throw PASS is forbidden (it hides bugs).
2. Cases MUST be deterministic (counter IDs, no wall-clock keys); ephemeral keys are acceptable (fresh trust root per run, documented).
3. New enforcement behavior MUST add a corpus case. Corpus version bumps with the runner (`conformance-vX`).
4. This suite measures THIS implementation. A neutral external-implementation runner is P3.
