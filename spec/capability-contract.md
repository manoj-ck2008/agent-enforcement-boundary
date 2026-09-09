# Capability Contract (normative)

Version: 0.1.0
Status: normative for v0.1

## 1. Purpose

A Capability Contract MUST bind a principal, purpose, resource, operation,
and data/effect constraints into a single auditable unit. Enforcement MUST
authorize the data and effects, not just the tool call.

## 2. Schema (v1)

```json
{
  "capability_version": "1",
  "id": "crm.customer.search",
  "principal": { "type": "agent", "id": "support-agent" },
  "purpose": { "id": "customer-support" },
  "resource": { "type": "customer", "scope": { "tenant": "authorized", "region": "actor.region" } },
  "operation": { "type": "query" },
  "constraints": { "max_rows": 25, "allowed_fields": ["id", "name", "status"] },
  "data_policy": { "maximum_classification": "INTERNAL" },
  "egress": { "allowed_destinations": ["support-ui"] },
  "effects": { "type": "READ" },
  "temporal": { "not_before": null, "not_after": null },
  "rate": { "max_per_minute": null },
  "approval": { "required": false },
  "policy_version": "policy@hash",
  "evidence": { "receipt": "required" }
}
```

### Normative rules

- A capability MUST have `id`, `principal.id`, `resource.type`, `operation.type`, `effects.type`.
- `allowed_fields` MUST be closed-world: fields not listed MUST NOT be readable.
- `scope.tenant` MUST default to actor tenant; cross-tenant MUST be explicit and linted as high-risk.
- Delegated capability MUST satisfy `delegated_authority ⊆ parent_authority` (I3) unless a trusted authority explicitly widens it; widening MUST be logged and require policy version bump.
- Capability MUST be versioned and hashable (canonical JSON + SHA-256).
- `policy_version` MUST pin the exact policy hash used at evaluation.

## 3. Effect types

`READ | OBSERVE | TRANSFORM | WRITE | SEND | DELETE | EXECUTE | DEPLOY | PAY | MUTATE`

- `READ/OBSERVE/TRANSFORM` MUST NOT produce external effects.
- `WRITE/SEND/DELETE/EXECUTE/DEPLOY/PAY/MUTATE` MUST traverse the effect lifecycle (authorize → reserve → execute → verify → commit).

## 4. Classification

Ordering: `PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED < SECRET`.
A capability with `maximum_classification: INTERNAL` MUST NOT authorize data classified above INTERNAL (I4).
