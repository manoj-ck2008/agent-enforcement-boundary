# Architecture Overview — Agent Enforcement Boundary v0.1

Agent → Framework → Boundary (identity, capability, policy, transform, classify, filter, info-flow, effect, approval, receipt) → MCP/HTTP/Postgres.

Enforcement owns semantics; integrates standards (MCP, A2A, OTel, Cedar/OPA shapes, OWASP ACS mappings).

Key invariants: I1 default-deny, I2 no widening, I3 delegation attenuation, I4 context safety, I5 approval binding, I6 receipt integrity, I7 state integrity, I8 no silent fail-open.

Deployment: embedded library (v0.1), sidecar/proxy + gateway conceptualized; host-enforced out of scope for v0.1. All modes documented in `docs/security/DEPLOYMENT_ASSURANCE.md`.

See `spec/` for normative contracts, `docs/architecture/runtime.md` for engine stages, `docs/architecture/state-machine.md` for transitions.
