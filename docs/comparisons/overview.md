# Comparisons (2026-09-09, factual, no strawman)

- Microsoft AGT: app-middleware governance, broad framework adapters, sub-ms. We complement with data-plane narrowing + effect lifecycle.
- AWS AgentCore: Cedar gateway, default-deny/forbid-wins (we mirror semantics locally). Cloud-bound; we are local-first/portable.
- Pipelock: network/MCP content scanning + receipts (we mirror receipt verifiability). Transport inspection vs our resource-aware authz.
- Docker MCP Gateway: containment/routing; compose, don't replace.
- OPA/Cedar: evaluation standards; our v0.1 evaluator is a minimal Cedar-shaped subset with a migration path (ADR-0002).
