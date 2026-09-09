# Policy Semantics (normative)

Version: 0.1.0

Policy authoring, storage, evaluation, and enforcement MUST be separated.

## Model

- Policy is data (YAML/JSON), versioned, hashable (SHA-256 of canonical JSON), testable, simulatable, explainable.
- Evaluation is deterministic: same `(policy_hash, capability, request, context)` MUST yield same decision.
- Decisions: `ALLOW | DENY | REQUIRE_APPROVAL | TRANSFORM | REQUIRE_STEP_UP`.
- Default: `DENY` (I1). No capability match MUST mean `DENY`.
- Conflict: `forbid` wins over `permit`. Overlapping permit/forbid MUST be reported by `boundary policy lint`.
- Fail stance: policy-engine failure MUST default to `DENY` (I8). Fail-open MUST require explicit `on_error: allow` on low-assurance actions and MUST be linted.

## Rule shape (v0.1)

```json
{
  "id": "support-search-internal",
  "permit": true,
  "principal": "support-agent",
  "operation": "customer.search",
  "when": { "purpose": "customer-support", "classification_lte": "INTERNAL" },
  "transform": { "max_rows": 25, "allowed_fields": ["id", "name", "status"] }
}
```

- `when` conditions MUST be pure (no I/O, no LLM).
- `transform` MUST be non-expanding: `narrow(policy(request)) ⊆ policy(request)` (I2). Unprovable transforms MUST `DENY`.

## Simulation

`boundary simulate policy.json request.json` MUST output decision, matched/unmatched rules, effective capability, transformations, data restrictions, required approval, potential side effects.
