# Authorization / Transformation / Data Classification / Information Flow / Effect Lifecycle / Delegation / Adapter Protocol / Conformance (normative index)

This index binds the remaining normative files. Each file MUST use RFC 2119 keywords.

- `authorization.md`: identity → capability resolution → policy evaluation → decision. MUST fail closed.
- `transformation.md`: AST-aware narrowing only. String-replace narrowing MUST be rejected. Every transform MUST record original/normalized/effective + policy reason + validation status. Unsafe → `DENY`.
- `data-classification.md`: `PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED < SECRET`. Propagation: output label = max(input labels). Sink rules: data above sink maximum MUST be denied/filtered.
- `information-flow.md`: track `source → transformation → session → derived → tool → destination` with taint set per session. Provenance SHOULD be preserved where the adapter can observe it.
- `effect-lifecycle.md`: `authorize → reserve → execute → verify → commit` with `authorization_id, effect_id, idempotency_key, reservation_id, commit_id, provider_correlation, receipt_id`. Where exact-once is impossible, the adapter MUST document `at-most-once | at-least-once | effectively-once | idempotent` and MUST NOT claim exact-once.
- `delegation.md`: delegation chain MUST attenuate (`child ⊆ parent`); widening requires trusted authority + audit. Receipt linkage MUST chain parent → child action IDs.
- `adapter-protocol.md`: adapters MUST implement `normalize → narrow → execute → filter → receipt` and MUST NOT bypass the state machine. MCP/HTTP/Postgres/A2A share the same wire capability schema.
- `conformance.md`: adapters MUST pass allow/deny/narrow/filter/cross-tenant/egress/identity/receipt/state-transition/idempotency scenarios in `conformance/`.
