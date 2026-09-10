# Authorization (normative)

Version: 0.4.0. Decision lattice and enforcement rules for `evaluate()` + engine.

## Decision lattice

`DENY` (terminal, fail-closed) · `REQUIRE_APPROVAL` / `REQUIRE_STEP_UP` (terminal without a token; engine MUST NOT execute) · `ALLOW` / `TRANSFORM` (proceed; TRANSFORM MUST narrow + filter).

## Rules

1. Evaluation is deterministic: same `(policy, request)` ⇒ same decision. Forbid-wins over permit; no permit ⇒ DENY (I1).
2. `on_error=allow` is NEUTRALIZED at enforcement: it yields `ALLOW + capability:null`, and the engine MUST DENY null capability (I1). The flag exists for explicit drills only, never for execution.
3. A decision to ALLOW/TRANSFORM MUST carry a non-null capability; otherwise DENY.
4. `REQUIRE_APPROVAL`/`REQUIRE_STEP_UP` bind to (action, resource, args, identity, policy version, expiry) when tokens exist (P1); until then they DENY.
5. `tracePolicy` MUST reproduce the decision rule-by-rule; any divergence is a P0 defect.
