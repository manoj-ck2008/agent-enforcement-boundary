# COMPETITIVE_POSITION — v0.2 refresh (2026-09-10, no live crawl in this env; deltas vs v0.1 brief)

Scope: Microsoft Agent Governance Toolkit (framework middleware + compliance maps), AWS AgentCore (managed Cedar/gateway/VPC), Preloop/Pipelock (egress/DLP, injection breadth), CPEX, Docker MCP Gateway, OWASP ACS, OPA/Cedar/CEL, MCP/A2A.

## What they do / what we do

- AGT: broadest framework coverage + policy templates. We do NOT compete on framework breadth; we integrate (MCP/HTTP adapters) and differentiate on resource-aware narrowing + filtering + effect lifecycle + portable receipts in one local-first runtime.
- AgentCore: managed scale + Cedar + VPC. We do NOT compete on managed hosting; we are the embeddable OSS primitive you can run offline with zero cloud; Cedar import is roadmap via provider abstraction (`core/policy-provider.ts`).
- Pipelock/Preloop: network DLP + injection detection breadth. We do NOT claim model-layer detection; we own enforcement semantics at the resource boundary (query narrowing, response filtering, egress, effect commit, receipts).
- OPA/Cedar/CEL: general policy evaluation. We integrate (abstraction defined, JSON-native default), never re-brand a language.

## Where we are uniquely strong (tested)

Parser-gated narrowing + tenant AND + response filtering + fail-closed approvals + attenuation + Ed25519 receipts + 19-case attack corpus + reproducible bench — in one deterministic TS runtime with CLI parity.

## Where we are weaker (honest)

No managed control plane, no network DLP breadth, no SSO/SIEM, no multi-dialect SQL, no durable ledger, no console, no Cedar/Rego import, no third-party audit.

## Integrate-don't-compete

MCP + A2A + OTel-attrs + HTTP + PG shapes; OPA/Cedar behind provider interface; framework SDKs (LangGraph/PydanticAI/OpenAI-Agents) via Python SDK + MCP/HTTP.

No fabricated gaps; dated; refresh with live release check before v1.0.
