# ADR-0002: Policy engine strategy — own enforcement semantics, Cedar-compatible data model

Status: accepted. Date: 2026-09-09.

Context: evaluated Cedar (AWS, analyzable, forbid-wins, needs schema + toolchain), OPA/Rego (mature, sidecar weight), CEL (embeddable, limited authz idioms). v0.1 must run local with zero cloud, deterministic, hashable, simulatable.

Decision: own minimal deterministic JSON/YAML policy evaluator for v0.1 with Cedar semantics (default-deny, forbid-wins, pure `when`, non-expanding `transform`). Capability/policy schemas versioned and documented as migration path to Cedar/OPA. Provide `policy validate|test|lint`, `simulate`, `explain`. Do NOT invent a Turing-complete language.

Consequences: no new policy language branding; future `cedar`/`rego` adapters can plug behind `policy/` interface without changing enforcement lifecycle.
