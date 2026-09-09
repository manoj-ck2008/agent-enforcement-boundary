# State Machine (normative)

Version: 0.2.0 (amends 0.1.0: +RECOVERY_REQUIRED, +UNKNOWN per §8 / ADR-0005)

## States

`RECEIVED → IDENTIFIED → NORMALIZED → AUTHORIZED → TRANSFORMED → EXECUTING → OBSERVED → FILTERED → COMMITTING → COMMITTED → RECEIPTED (terminal)`

Terminal failures: `DENIED | INVALID | POLICY_ERROR | TRANSFORMATION_ERROR | EXECUTION_ERROR | RESPONSE_POLICY_ERROR | EFFECT_COMMIT_ERROR | RECEIPT_ERROR | TIMEOUT | CANCELLED | RECOVERY_REQUIRED | UNKNOWN`

## Legal transitions

```
RECEIVED -> IDENTIFIED
IDENTIFIED -> NORMALIZED | INVALID
NORMALIZED -> AUTHORIZED | DENIED
AUTHORIZED -> TRANSFORMED
TRANSFORMED -> EXECUTING | TRANSFORMATION_ERROR
EXECUTING -> OBSERVED | EXECUTION_ERROR | TIMEOUT | UNKNOWN
OBSERVED -> FILTERED | RESPONSE_POLICY_ERROR | UNKNOWN
FILTERED -> COMMITTING | EFFECT_COMMIT_ERROR
COMMITTING -> COMMITTED | EFFECT_COMMIT_ERROR | RECOVERY_REQUIRED
COMMITTED -> RECEIPTED | RECEIPT_ERROR
DENIED|INVALID|*ERROR|TIMEOUT|CANCELLED|RECOVERY_REQUIRED|UNKNOWN -> terminal (MUST NOT transition)
```

`RECOVERY_REQUIRED`: uncertain effect outcome (timeout after provider call, crash during commit, receipt-signer down after commit). Operator runbook required; retry MUST bind same `effect_id` + `idempotency_key`, MUST NOT re-authorize materially different request.
`UNKNOWN`: execution observation failed (adapter returned malformed/contradictory result). Treated as terminal-denied for downstream effects.

## Per-state invariants (abridged; engine enforces via assertTransition)

| State | Entry invariant | Stored | Allowed → | Forbidden | Retry/timeout | Recovery | Telemetry |
|---|---|---|---|---|---|---|---|
| RECEIVED | raw request present | raw req | IDENTIFIED | * | N/A | N/A | request received |
| IDENTIFIED | identity validated (U7) | IdentityContext | NORMALIZED, INVALID | * | invalid → INVALID | fix principal | identity resolved |
| NORMALIZED | operation+resource present | normalized req | AUTHORIZED, DENIED | EXECUTING | N/A | N/A | normalized |
| AUTHORIZED | ALLOW/TRANSFORM only (U1 fail-closed) | Evaluation+capability | TRANSFORMED | EXECUTING (skip transform) | N/A | N/A | policy evaluated |
| TRANSFORMED | effective_sql ⊆ authorized (I2) | effective_sql | EXECUTING, TRANSFORMATION_ERROR | COMMITTED | unsafe → TRANSFORMATION_ERROR | rewrite query | request transformed |
| EXECUTING | backend sees ONLY effective req | effective req | OBSERVED, EXECUTION_ERROR, TIMEOUT, UNKNOWN | COMMITTED | timeout → TIMEOUT | retry same effect_id | resource executed |
| OBSERVED | backend result captured | raw rows | FILTERED, RESPONSE_POLICY_ERROR, UNKNOWN | COMMITTED | malformed → UNKNOWN | quarantine rows | observed |
| FILTERED | filtered ⊆ authorized; egress checked (I4/U3) | filtered rows | COMMITTING, EFFECT_COMMIT_ERROR | COMMITTED (skip commit for writes) | egress fail → RESPONSE_POLICY_ERROR | tighten capability | response filtered |
| COMMITTING | reservation held (writes) | EffectRecord | COMMITTED, EFFECT_COMMIT_ERROR, RECOVERY_REQUIRED | RECEIPTED | uncertain → RECOVERY_REQUIRED | runbook | effect committing |
| COMMITTED | commit_id assigned | commit_id | RECEIPTED, RECEIPT_ERROR | * | signer down → RECEIPT_ERROR | re-sign same payload | effect committed |
| RECEIPTED | verifiable receipt (I6) | Receipt | terminal | * | N/A | N/A | receipt generated |

## Invariants

- I7: MUST NOT reach COMMITTED without AUTHORIZED → TRANSFORMED → EXECUTING → OBSERVED → FILTERED.
- Runtime MUST reject `DENIED → EXECUTING`, `RECEIVED → COMMITTED`, `EXECUTING → COMMITTED`.
- Every transition MUST emit audit event + structured log with `{action_id, from, to, policy_hash, capability_id}` (OTel attrs via `toOtelAttributes`).
- `RECEIPTED` MUST include verifiable receipt with 24h expiry; otherwise `RECEIPT_ERROR`.
- Retry MUST create new EXECUTING attempt bound to same `effect_id` + `idempotency_key`; MUST NOT re-authorize materially different request without new approval.

## Persistence

volatile: trace[], FlowSession taint. durable: EffectLedger (v0.2 VOLATILE — see LIMITATIONS; production needs DurableEffectStore). reconstructable: effective_sql, filtered rows. authoritative: signed Receipt.
