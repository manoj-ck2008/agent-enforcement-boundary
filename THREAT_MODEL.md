# Threat Model (v0.1)

Trust boundary: agent/framework (untrusted for authz) → Boundary (trusted for decisions/transform/filter/receipt) → tools/data (untrusted inputs, authoritative effects).

Protects against: tool misuse, field/row/tenant escalation, unrestricted export, confused deputy via purpose/tenant binding, approval reuse, effect replay/duplication, receipt forgery, prompt-injection payloads that arrive as tool args (via narrowing/filter, not LLM judgment).

Does NOT protect against (v0.1): direct DB/API access bypassing the boundary (needs sidecar/gateway + network policy), compromised host, malicious adapter with signing keys, stolen long-lived credentials, policy poisoning via write access to policy files (needs code review + signed policy in roadmap), side channels.

Fail stances: policy engine down → DENY; transform unsafe → DENY; filter unavailable → DENY (RESPONSE_POLICY_ERROR); signer down → DENY high-assurance, configurable for READ; telemetry down → continue only if policy permits.
