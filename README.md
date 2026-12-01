# Agent Enforcement Boundary

![Zero Dependencies](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Tests](https://img.shields.io/badge/tests-143%20passing-success)
![Conformance](https://img.shields.io/badge/attack%20conformance-72%2F72%20(L0--L7)-success)
![Node](https://img.shields.io/badge/node-%3E%3D20-339933?logo=node.js)
![Python](https://img.shields.io/badge/python-%3E%3D3.10%20core%20beta-3776AB?logo=python)

> **Authorize the data and side effects, not just the tool call.**

A **zero-runtime-dependency**, sub-millisecond TypeScript/Node.js runtime (plus a zero-dep Python Core SDK in beta) that enforces what AI agents can read, query, transmit, and mutate at the actual resource boundary.

Most agent guardrails stop at *"may this agent call `customer.search`?"* Real production breaches happen one step deeper:
- `SELECT *` leaking `ssn`, `SELECT id FROM admin_secrets` querying unauthorized tables, or `WHERE id = 1; DROP TABLE customers` sneaking past regex filters
- Blind inference via `WHERE SSN LIKE '9%'` or `ORDER BY salary DESC`
- Nested JSON payloads (`internal_audit.email`) or unstructured plain-text MCP responses leaking PII into the LLM context window
- Outbound `fetch()` SSRF hitting `http://[::ffff:127.0.0.1]/admin`, `http://localhost./admin`, `http://[2002:7f00:0001::1]/`, DNS-rebinding to `127.0.0.1`, or following a `302` redirect to AWS metadata (`169.254.169.254`)
- Retried or concurrent `billing.charge` tool calls double-charging customers
- Prompt-injected argument mutation after a human clicked "Approve"

```text
AGENT / LLM / MCP CLIENT
  │
  ▼
BOUNDARY (pre-execution, < 0.03 ms)
  ├── 1. Identity & Policy    -> default-deny, forbid-wins, resource/tenant/arg predicates (when.args)
  ├── 2. Approval Gate (I5)   -> Ed25519 single-use ApprovalToken bound to exact input_hash
  ├── 3. SQL AST Narrower     -> zero-dep lexer + recursive-descent AST + 3-valued tautology prover
  │                              (blocks stacked SQLi, UNION, JOIN, subqueries, OR 1<2, NOT (id<id), id=1 OR id!=1, table escapes)
  ├── 4. Pre-Exec Effect Lock -> reserves explicit idempotency_key + payload fingerprint BEFORE execution
  │
  ▼  (never invoked on denial, invalid SQL, unauthorized table, or concurrent write)
MCP TOOL / POSTGRES POOL / FETCH (SSRF CIDR + post-policy DNS rebinding + manual redirect hops)
  │
  ▼
BOUNDARY (post-execution)
  ├── 5. Dot-Path Filter      -> exact dot-paths (profile.name), wildcards (profile.*), masking ([REDACTED])
  ├── 6. Effect Commit        -> persisted via pluggable BoundaryStore (JsonFileBoundaryStore / memory)
  └── 7. Receipt Hash Chain   -> SHA-256 + Ed25519 signed receipt linked to prev_receipt_hash
```

---

## Try the Live 7-Scenario Attack Demo in 10 Seconds

Zero databases, zero API keys, zero setup:

```bash
git clone https://github.com/manoj-ck2008/agent-enforcement-boundary.git
cd agent-enforcement-boundary
npm install
npm run demo
```

Or run the CLI directly after installing: `npx agent-enforcement-boundary demo`.

```text
=== Agent Enforcement Boundary v1.0.0: Live Attack & Defense Demo ===

1. [PASS] Dot-path PII filter + masking (customer.get)
   Output to LLM : {"id":"c_101","profile":{"name":"Alice Sharma","phone":"[REDACTED]"}}
   Stripped keys : profile.ssn, internal_audit

2. [PASS] SQL AST narrowing via guardPgPool (ORDER BY + $1 + LIMIT clamp)
   Executed SQL  : SELECT c.id, c.name, c.status FROM customers AS c WHERE (c.status = $1) AND c.org_id = 'acme' ORDER BY c.id DESC LIMIT 25
   Filtered rows : [{"id":1,"name":"Alice Sharma","status":"active"}]

3. [BLOCKED] SQL AST attack (TransformationError): SELECT id FROM customers WHERE id = 1; DROP TABLE customers
3. [BLOCKED] SQL AST attack (TransformationError): SELECT id FROM customers WHERE id = 1 OR 1 < 2
   DB calls made : 0 (blocked before SQL execution)

4. [BLOCKED] Blind WHERE side-channel (TransformationError): refusing: WHERE references unauthorized filter column 'ssn' (side-channel guard)

5a. [BLOCKED] IPv4-mapped IPv6 SSRF (PolicyError): SSRF denied: loopback/private IPv6 host ::ffff:7f00:1 (allowlist required)
5b. [BLOCKED] 302 Redirect to IMDS (PolicyError): hops=1, SSRF denied: metadata host 169.254.169.254

6. [PASS] Pre-execution idempotency: 2 calls -> handler ran 1 time (replayed=true)

7a. [BLOCKED] Approval payload mutation ($50 token on $5000 refund): AuthorizationDenied
7b. [PASS] $50 refund approved (approval_id=...)
7c. [PASS] Verified 5-link Ed25519 receipt hash chain offline (valid=true)
```

---

## Drop-In Ecosystem Integrations

### 1. Wrap Vercel AI SDK / OpenAI Tool Maps in One Line (`guardTools`)

```ts
import { createBoundary, JsonFileBoundaryStore } from 'agent-enforcement-boundary';

const boundary = createBoundary({
  policy,
  store: new JsonFileBoundaryStore('./boundary-state.json'), // optional crash-safe persistence
});

// Preserves tool descriptions and schemas; enforces authz, when.args thresholds,
// dot-path PII stripping, pre-execution idempotency, and signed receipts.
const safeTools = boundary.guardTools(agentTools, {
  principal: 'support-agent',
  tenant: 'acme',
  purpose: 'customer-support',
});
```

### 2. Wrap `pg.Pool` / `pg.Client` (`guardPgPool`)

```ts
import { createBoundary, guardPgPool } from 'agent-enforcement-boundary';

const boundary = createBoundary({ policy });
const db = guardPgPool(pool, boundary, {
  principal: 'support-agent',
  tenant: 'acme',
  purpose: 'customer-support',
});

// AST-narrowed to allowed tables & columns, tenant-scoped, clamped LIMIT,
// with $1 parameters passed straight through to pg.
const { rows, effectiveSql, receipt } = await db.query(
  'SELECT * FROM customers WHERE status = $1 ORDER BY id DESC LIMIT 500',
  ['active'],
);
```

### 3. Wrap MCP Server `CallTool` Handlers (`createMcpToolGuard`)

```ts
import { createBoundary, createMcpToolGuard } from 'agent-enforcement-boundary';

const guardMcp = createMcpToolGuard(
  createBoundary({ policy }),
  (req) => ({ principal: 'support-agent', tenant: 'acme', purpose: 'customer-support' }),
  { attachReceiptMeta: true, returnErrorResultOnDeny: true },
);

// Filters/masks JSON inside `content[].text`, `content[].resource.text`, and `structuredContent`,
// supports mask-only mode (`mask_fields` without `allowed_fields`), denies non-JSON text/blob/media
// blocks when `allowed_fields` is set, and attaches `_meta.boundary_receipt`.
const result = await guardMcp(mcpRequest, downstreamToolHandler);
```

### 4. Wrap Outbound `fetch` with CIDR + DNS Rebinding + Redirect Protection (`guardFetch`)

```ts
const { response, receipt } = await boundary.guardFetch({
  method: 'POST',
  url: 'https://api.crm.example.com/tickets',
  body: { ticketId: 'T-42' },
  principal: 'support-agent',
  tenant: 'acme',
  purpose: 'customer-support',
  followRedirects: true, // Re-runs SSRF, DNS, and destination checks on every 3xx hop
});
```

---

## What It Enforces

| Layer | Guarantee | Implementation |
| :--- | :--- | :--- |
| **Authorization** | Default-deny, forbid-wins, `resource`/`tenant`/`when.args` predicates, linear `O(n+m)` ReDoS-free globs (`billing.*`), single-use Ed25519 `ApprovalToken` bound to `input_hash` | `core/policy.ts`, `core/approval.ts`, `core/engine.ts` |
| **SQL AST Narrower** | Zero-dep lexer, recursive-descent `simple-select-v2` AST parser, 3-valued tautology prover (including complementary comparisons `id=1 OR id!=1`, `id<5 OR id>=5`, `LIKE`/`NOT LIKE`), case-insensitive identifiers, `allowed_tables`, blind `WHERE`/`ORDER BY` column guard | `core/sql-ast.ts`, `core/transform.ts` |
| **Dot-Path Response Filter** | Exact dot-paths (`profile.name`), wildcards (`profile.*`), `[REDACTED]` field masking (including mask-only mode), `__proto__` stripping, depth cap `32` | `core/transform.ts`, `adapters/mcp.ts` |
| **SSRF & Egress Gate** | IPv4/IPv6 CIDR parsing (`[::ffff:127.0.0.1]`, `[2002:7f00:1::1]`, `[fe80::1]`, `localhost.`), post-policy DNS-rebinding lookup, manual redirect validation, mandatory HTTP egress allowlists | `core/net.ts`, `adapters/http.ts` |
| **Pre-Exec Effect Lock** | Reserves explicit `idempotency_key` + payload fingerprint before handler runs; prevents duplicate side effects and concurrent races | `core/effects.ts`, `core/store.ts`, `core/engine.ts` |
| **Delegation** | Closed-world fail-closed capability attenuation (`isAttenuated`) across fields, `denied_fields`/`mask_fields`, `allowed_filter_fields`, tables, rows, classification, destinations, purpose, temporal bounds, scope, and rate | `core/capability.ts`, `adapters/a2a.ts` |
| **Receipt Hash Chain** | SHA-256 input/output hashes + Ed25519 signatures chained via `prev_receipt_hash` (`verifyReceiptChain`) | `core/receipts.ts` |

---

## Verification & Measured Performance

Run the complete local verification suite:

```bash
npm run lint         # TypeScript strict typecheck (0 runtime dependencies)
npm test             # 143 unit, integration, adapter, and property-fuzz tests across 39 suites
npm run conformance  # 72/72 adversarial attack conformance cases (L0-L7)
npm run benchmark    # Reproducible micro-benchmarks (p50/p95/p99)
```

Measured local benchmark (`win32`, Node `v26.13.0`, `logLevel: 'silent'`, see [docs/benchmarks/baseline.json](docs/benchmarks/baseline.json)):

| Operation | p50 | p99 | CI Gate |
| :--- | ---: | ---: | :--- |
| Policy evaluation | `0.0033 ms` | `0.034 ms` | `< 0.25 ms` |
| SQL AST parse + narrow (`ORDER BY` + tenant + `LIMIT`) | `0.0047 ms` | `0.034 ms` | `< 0.50 ms` |
| Dot-path response filter | `0.0013 ms` | `0.005 ms` | |
| Ed25519 receipt signing | `0.075 ms` | `0.165 ms` | |
| Full end-to-end request (all stages + Ed25519 receipt) | `0.112 ms` | `0.429 ms` | `< 3.00 ms` |

---

## CLI & Python Core SDK (Beta)

### CLI Commands

```bash
npm run build
node ./dist/cli/cli.js demo
node ./dist/cli/cli.js conformance
node ./dist/cli/cli.js policy lint examples/demo/policy.json
node ./dist/cli/cli.js simulate examples/demo/policy.json examples/demo/request.json --json
node ./dist/cli/cli.js approve examples/demo/policy.json examples/demo/request.json --approver lead@acme.com
node ./dist/cli/cli.js verify-chain receipts.json --key .boundary-keys.json
node ./dist/cli/cli.js doctor
```

### Python Core SDK (Beta, `sdk/python/boundary_sdk`)

Zero-dependency Python `>= 3.10` package covering SQL AST narrowing (`sql_ast.py` with `allowed_tables`, case-insensitive column guards, and complementary comparison tautology checks), `ipaddress` IPv4/IPv6 CIDR `check_ssrf`, dot-path `filter_rows`, fail-closed `is_attenuated`, and a `Boundary(policy)` runtime (`guard_tool`, `guard_query`, `guard_fetch` with HMAC-SHA256 receipts). Verified with 8 unit tests (`test_boundary_sdk.py`) plus built-in selftests. Note: Ed25519 asymmetric approval tokens, DNS-rebinding lookups, and receipt hash-chain verification are currently TypeScript-only.

```bash
pip install -e ./sdk/python
python -m unittest discover -s sdk/python/tests -v
python sdk/python/boundary_sdk/__init__.py
```

---

## Try to Break It (Red-Team Conformance)

Found an edge case in `simple-select-v2` SQL AST narrowing, SSRF IPv4/IPv6 parsing, or dot-path JSON filtering? Submit a reproduction case against [conformance/run.ts](conformance/run.ts) (see [SECURITY.md](SECURITY.md) for private security disclosures). Every confirmed bypass is added to the public L0-L7 conformance suite with contributor credit.

---

## Honest Scope & Limitations

See [SECURITY.md](SECURITY.md) and [ARCHITECTURE.md](ARCHITECTURE.md) for full details:
- **In-process assurance:** Governs tool, SQL, and HTTP seams inside your Node.js or Python process; OS/kernel process sandboxing (containers/microVMs) is complementary, not replaced.
- **SQL dialect subset:** Supports single-table `SELECT` (`simple-select-v2`) and intentionally fails closed on `JOIN`s, CTEs, subqueries, and SQL functions. Pair with PostgreSQL RLS for defense in depth.
- **Single-node persistence out of the box:** Synchronous `BoundaryStore` (`JsonFileBoundaryStore` / `MemoryBoundaryStore`) persists effects, consumed approval nonces, and receipt chain heads on one node (and across shared in-process instances); multi-replica Postgres/Redis backends are planned around the exported `AsyncBoundaryStore` contract.

---

## License

Apache-2.0. See [LICENSE](LICENSE).
