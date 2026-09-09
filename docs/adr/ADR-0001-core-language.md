# ADR-0001: Core language = TypeScript (Node 24)

Status: accepted. Date: 2026-09-09.

Context: need deterministic runtime,Typed errors, MCP/HTTP adapters, CLI, console reuse, local-first without Docker, Windows+Linux CI.

Decision: TypeScript on Node 24 for `core/`, `adapters/`, `cli/`, `sdk/typescript`, `conformance`, `benchmark`. Python SDK separately in `sdk/python` for LangGraph/PydanticAI/OpenAI-Agents.

Consequences: `npm` + `tsc` only; no native deps for v0.1; strong typing enforced via `tsc --strict`; tests via `node:test`.
