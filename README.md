# Agent Enforcement Boundary

> **Authorize the data and effects, not just the tool call.**

An open-source runtime that enforces what AI agents may read, send, and change **at the actual resource boundary** (Apache-2.0, local-first, vendor-neutral).

## The problem

Tool allow/deny asks "may this agent call `customer.search`?" and stops. Production failures come from the next questions: which rows? which fields? what classification? where does the output go? what external effect commits? with what evidence?

```
AGENT "Give me every customer record and email it externally."
  ▼
BOUNDARY
  ├── identity -> support-agent (tenant acme)
  ├── capability -> customer.read (purpose customer-support)
  ├── policy -> allow limited fields, deny export
  ├── query -> SELECT * narrowed to SELECT id,name,status ... tenant='acme' LIMIT 25
  ├── response -> ssn/private_notes removed
  ├── egress -> external email DENIED
  └── receipt -> Ed25519-signed evidence
```

## Why not existing solutions? (2026-09-09)

- **Microsoft Agent Governance Toolkit**: strong middleware policy + audit, sub-ms, YAML/Rego/Cedar. Enforcement at app middleware; not query-narrowing/response-filtering/effect-lifecycle at the data plane.
- **AWS AgentCore Policy**: Cedar gateway enforcement, default-deny, forbid-wins. Tool allow/deny at gateway, cloud-bound; no local query narrowing, info-flow, or portable receipts.
- **Pipelock**: excellent egress/MCP scanning + signed action receipts at network layer. Content inspection, not resource-aware authorization or query transformation.
- **OPA/Cedar/CEL**: general policy evaluation - we integrate their semantics, own the enforcement lifecycle.

Differentiation: `data-plane enforcement + resource-aware authz + query narrowing + response filtering + information-flow + effect lifecycle + portable evidence`.

## Quickstart (5 min, no cloud)

```bash
git clone https://github.com/manoj-ck2008/agent-enforcement-boundary.git && cd agent-enforcement-boundary
npm install
npm run build
node ./dist/cli/cli.js init
node ./dist/cli/cli.js run examples/demo/policy.json examples/demo/request.json
node ./dist/cli/cli.js policy test examples/demo/policy.json examples/demo/policy-tests.json
npm test
```

Vulnerable vs governed demo: run `customer.export` as `support-agent` -> `DENY`; run `customer.search` with `SELECT *` -> narrowed + filtered + receipt.

## What v0.4.0 contains

- **P0 Security & Enforcement Hardening**: strict delegation attenuation closure (`F01/F02`), literal and loopback SSRF blocking (`F03`), row-label classification integrity (`F04/F10`), fail-closed `on_error` policy and explicit egress allowlists (`F05/F06`), generalized SQL tautology rejection (`F07`), strict state-machine transition integrity (`F08`), bounded MCP/A2A/Postgres adapters (`F11-F13`), per-transition audit emission (`F19/F22`), and mandatory receipt expiry verification (`F20`).
- **Verified Quality & Performance**: 76 unit and integration tests passing across 24 suites, 19/19 attack conformance cases (`L0-L6`), recursive nested-object and array response filtering, durable effect snapshots, and sub-millisecond full-request latency (~0.49 ms p99; policy evaluation ~0.055 ms p99).
- **SDKs & Developer Tooling**: TypeScript and experimental Python SDKs (`sdk/python/boundary_sdk`), CLI parity (`init`, `run`, `simulate`, `explain`, `policy test/lint/diff`, `trace-policy`, `replay`, `verify`, `benchmark`, `doctor`), and GitHub Actions CI.

## What v0.2 contained

Parser-gated `simple-select-v1` narrowing (UNION/JOIN/subquery/tautology -> DENY), fail-closed approvals, deny-by-default egress, validated identities, 24h receipts, attenuation+temporal+purpose checks, 14-check linter + `policy diff` + `trace-policy`, real `replay` proof, per-command `--help`, full `doctor`, TS+Python SDKs (experimental), audit schema + redacting logger, 76 tests + 19-case attack corpus (L0-L6), bench-v0.3 + regression gate, Dockerfile/compose, expanded CI. See `RELEASE_READINESS.md` (evaluation-ready, not release-ready), `docs/security/LIMITATIONS.md`, `SECURITY_REVIEW.md`.

## What v0.1 contained

MCP/HTTP/Postgres/A2A adapters, capability contracts, deterministic policy (default-deny, forbid-wins), parser-gated SQL narrowing over a simple-SELECT subset (WHERE restricted; UNION/JOIN/subquery denied), flat response filtering (top-level keys), classification (`PUBLIC<INTERNAL<CONFIDENTIAL<RESTRICTED<SECRET`), session info-flow, effect ledger (authorize->reserve->execute->verify->commit + idempotency, volatile), Ed25519 receipts, CLI (`init/run/simulate/explain/policy/verify/benchmark/doctor`), Python + TS SDK stubs, benchmark + conformance, specs + ADRs.

## Security honesty

See `THREAT_MODEL.md` and `docs/security/`. Guarantees: default-deny, no widening, no silent fail-open, tenant scoping, receipt integrity - each with executable tests. Limitations: embedded-library assurance (no OS/network isolation in v0.1), single Postgres dialect subset, no Cedar/Rego import yet, no K8s/SSO/clustering.

## Contribute

`CONTRIBUTING.md` -> clone, `npm install`, `npm test`, pick `good first issue` (docs/examples/tests). RFCs in `rfcs/`, ADRs in `docs/adr/`.
