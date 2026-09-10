# CANONICAL DOCUMENT — what this system is, and what it guarantees (v0.4.0)

This is the single authoritative definition. On any conflict between this document and code/docs, file a bug: code is wrong unless an ADR explicitly supersedes here.

## 1. System definition

The Agent Enforcement Boundary is a deterministic, embeddable runtime that governs what autonomous agents may read, transmit, and cause at the resource boundary. It owns enforcement semantics and integrates existing standards (Cedar/OPA/CEL for evaluation, MCP/A2A for interop, OTel for telemetry) without re-branding them.

```
AGENT → FRAMEWORK → ENFORCEMENT BOUNDARY → RESOURCE / DATA / EFFECT
```

The boundary reasons about identity, capability, resource, operation, policy, scope, classification, information flow, transformation, egress, approval, effect lifecycle, evidence. The model and the framework are NEVER the security boundary.

## 2. Security invariants (normative)

- **I1 default-deny**: no capability ⇒ no action. Engine DENYs null capability even when policy evaluation says ALLOW (neutralizes `on_error=allow`).
- **I2 no widening**: `effective_request ⊆ authorized_request`. Unparseable/unsafe ⇒ TRANSFORMATION_ERROR, never best-effort.
- **I3 attenuation**: `child ⊆ parent` on fields, max_rows, classification, destinations, purpose, temporal window, AND resource, operation, scope, rate. Unbounded child vs bounded parent ⇒ NOT attenuated.
- **I4 sink safety**: data above a destination cap MUST NOT cross. Session label = max(request label, row labels); row labels come from adapters, never from the requester alone.
- **I5 approval binding**: approval for A never authorizes B. REQUIRE_APPROVAL/STEP_UP without a token ⇒ DENIED (fail-closed).
- **I6 receipt integrity**: canonical JSON + SHA-256 + Ed25519 + kid + 24h expiry. Missing/expired ⇒ INVALID by default. Tamper ⇒ INVALID.
- **I7 state integrity**: COMMITTED unreachable without AUTHORIZED→…→FILTERED. Terminal states immutable. CANCELLED only from pre-commit states. Every transition emits an audit event.
- **I8 explicit failure stance**: engine error ⇒ DENY unless a documented, explicit override exists — and overrides never execute effects.

Corollary (replay): same `idempotency_key` binds the SAME effect; replays never re-execute providers; uncertain duplicates ⇒ RECOVERY_REQUIRED.

## 3. Guarantee tiers (see `docs/security/LIMITATIONS.md` for the binding list)

Guaranteed (tested) · Conditionally guaranteed (deployment/config dependent) · Not guaranteed · Out of scope. Marketing language ("secure", "zero-trust") is FORBIDDEN in docs; every claim cites a tier + test.

## 4. Normative hierarchy

`docs/CANONICAL.md` → `spec/*` → ADRs → code → guides. Specs use RFC-2119. Versions (`runtime/schema/policy/receipt/bench/conformance`) evolve independently; breaking spec changes require MAJOR bump + migration tool/notes.

## 5. Non-goals (durable)

Not a framework, model, IAM/KMS/network replacement, managed cloud, or K8s operator. Composes with all of them. Direct resource access bypassing the boundary is OUT OF SCOPE and must be closed by deployment, or the boundary is advisory.
