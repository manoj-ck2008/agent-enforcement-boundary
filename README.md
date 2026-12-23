# Agent Enforcement Boundary

> **Asking an LLM politely in the system prompt is not access control.**

A zero-runtime-dependency security layer (TypeScript / Node.js, plus a zero-dep Python Core SDK in beta) that sits between AI agents and real databases, MCP tools, and outbound HTTP.

Most agent guardrails stop at *"may this agent call `customer.search`?"* Real incidents happen one step deeper:
- `SELECT *` leaking `ssn`, `SELECT id FROM admin_secrets` reaching unauthorized tables, or `WHERE id = 1; DROP TABLE customers` slipping past regex filters
- Blind inference via `WHERE ssn LIKE '9%'` or `ORDER BY salary DESC`
- Nested JSON payloads (`internal_audit.email`) or plain-text MCP responses carrying PII straight back into the model context
- Outbound `fetch()` SSRF hitting `http://[::ffff:127.0.0.1]/admin`, `http://localhost./admin`, DNS-rebinding to loopback, or following a `302` redirect into AWS metadata (`169.254.169.254`)
- Retried or concurrent `billing.charge` calls double-charging the same customer
- Prompt-injected argument changes after a human already clicked "Approve"

```text
AGENT / LLM / MCP CLIENT
  |
  v
BOUNDARY (pre-execution)
  |-- 1. Identity & Policy    -> default-deny, forbid-wins, resource/tenant/arg checks
  |-- 2. Approval Gate        -> Ed25519 single-use ApprovalToken bound to exact input_hash
  |-- 3. SQL AST Narrower     -> zero-dep lexer, recursive-descent AST, 3-valued tautology prover
  |                              (blocks stacked SQLi, UNION, JOIN, subqueries, OR 1<2, table escapes)
  |-- 4. Pre-Exec Effect Lock -> reserves idempotency_key + payload fingerprint before running
  |
  v  (never invoked on denial, invalid SQL, unauthorized table, or concurrent write)
MCP TOOL / POSTGRES POOL / FETCH (IPv4/IPv6 CIDR + post-policy DNS rebinding + redirect checks)
  |
  v
BOUNDARY (post-execution)
  |-- 5. Dot-Path Filter      -> exact paths (profile.name), wildcards (profile.*), [REDACTED] masking
  |-- 6. Effect Commit        -> persisted via pluggable BoundaryStore (JsonFileBoundaryStore / memory)
  +-- 7. Receipt Hash Chain   -> SHA-256 + Ed25519 signed receipt linked to prev_receipt_hash
```

## Try the 7-Scenario Attack Demo in 10 Seconds

Zero databases, zero API keys, zero setup. *(Not published to npm yet, clone the repo first.)*

```bash
git clone https://github.com/manoj-ck2008/agent-enforcement-boundary.git
cd agent-enforcement-boundary
npm install
npm run demo
```

Sample output:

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

## Drop-In Adapters

### 1. Wrap Tool Maps (`guardTools`)

```ts
import { createBoundary, JsonFileBoundaryStore } from 'agent-enforcement-boundary';

const boundary = createBoundary({
  policy,
  store: new JsonFileBoundaryStore('./boundary-state.json'), // optional crash-safe persistence
});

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

// AST-narrowed to allowed tables and columns, tenant-scoped, clamped LIMIT,
// with $1 parameters passed straight through to pg.
const { rows, effectiveSql, receipt } = await db.query(
  'SELECT * FROM customers WHERE status = $1 ORDER BY id DESC LIMIT 500',
  ['active'],
);
```

### 3. Wrap MCP `CallTool` Handlers (`createMcpToolGuard`)

```ts
import { createBoundary, createMcpToolGuard } from 'agent-enforcement-boundary';

const guardMcp = createMcpToolGuard(
  createBoundary({ policy }),
  (req) => ({ principal: 'support-agent', tenant: 'acme', purpose: 'customer-support' }),
  { attachReceiptMeta: true, returnErrorResultOnDeny: true },
);

const result = await guardMcp(mcpRequest, downstreamToolHandler);
```

### 4. Wrap Outbound `fetch` (`guardFetch`)

```ts
const { response, receipt } = await boundary.guardFetch({
  method: 'POST',
  url: 'https://api.crm.example.com/tickets',
  body: { ticketId: 'T-42' },
  principal: 'support-agent',
  tenant: 'acme',
  purpose: 'customer-support',
  followRedirects: true, // re-runs SSRF, DNS, and allowlist checks on every 3xx hop
});
```

## What It Enforces

| Layer | Guarantee | Code |
| :--- | :--- | :--- |
| **Authorization** | Default-deny, forbid-wins, `resource`/`tenant`/`when.args` checks, linear ReDoS-free globs, single-use Ed25519 `ApprovalToken` bound to `input_hash` | `core/policy.ts`, `core/approval.ts`, `core/engine.ts` |
| **SQL AST Narrower** | Hand-written lexer, recursive-descent `simple-select-v2` parser, 3-valued tautology prover (`id=1 OR id!=1`, `OR 1<2`, etc.), table allowlist, blind `WHERE`/`ORDER BY` column guard | `core/sql-ast.ts`, `core/transform.ts` |
| **Response Filter** | Exact dot-paths (`profile.name`), wildcards (`profile.*`), `[REDACTED]` masking (including mask-only mode), `__proto__` stripping, depth cap `32` | `core/transform.ts`, `adapters/mcp.ts` |
| **SSRF & Egress** | IPv4/IPv6 CIDR parsing (`[::ffff:127.0.0.1]`, `[2002:7f00:1::1]`, `localhost.`), post-policy DNS-rebinding lookup, manual redirect validation, egress allowlists | `core/net.ts`, `adapters/http.ts` |
| **Effect Locking** | Reserves `idempotency_key` + payload fingerprint before execution to stop duplicate writes and concurrent races | `core/effects.ts`, `core/store.ts`, `core/engine.ts` |
| **Delegation** | Fail-closed capability attenuation (`isAttenuated`) across fields, tables, row limits, classification, destinations, purpose, expiry, and rate | `core/capability.ts`, `adapters/a2a.ts` |
| **Receipts** | SHA-256 input/output hashes + Ed25519 signatures chained via `prev_receipt_hash` (`verifyReceiptChain`) | `core/receipts.ts` |

## Local Verification & CLI

```bash
npm run lint         # TypeScript strict check
npm test             # Unit, integration, adapter, and fuzz tests
npm run conformance  # Adversarial L0-L7 attack conformance suite
npm run benchmark    # Reproducible micro-benchmarks (baseline in docs/benchmarks/baseline.json)
```

CLI commands (after `npm run build`):

```bash
node ./dist/cli/cli.js demo
node ./dist/cli/cli.js conformance
node ./dist/cli/cli.js policy lint examples/demo/policy.json
node ./dist/cli/cli.js simulate examples/demo/policy.json examples/demo/request.json --json
node ./dist/cli/cli.js approve examples/demo/policy.json examples/demo/request.json --approver lead@acme.com
node ./dist/cli/cli.js verify-chain receipts.json --key .boundary-keys.json
node ./dist/cli/cli.js inspect receipts.json --html > report.html
node ./dist/cli/cli.js policy diff old-policy.json new-policy.json --impact
node ./dist/cli/cli.js doctor
```

### Python Core SDK (Beta, `sdk/python/boundary_sdk`)

Zero-dependency Python `>= 3.10` package covering policy evaluation (`resource`, `when.tenant`, `when.args`, linear globs), SQL AST narrowing (`sql_ast.py`), IPv4/IPv6 CIDR `check_ssrf`, dot-path `filter_rows`, fail-closed `is_attenuated`, and a `Boundary(policy)` runtime (`guard_tool`, `guard_query`, `guard_fetch`, and `verify_receipt_chain` with HMAC-SHA256 receipts). Asymmetric Ed25519 approval tokens, DNS-rebinding checks, and persistent file stores remain TypeScript-only for now.

```bash
pip install -e ./sdk/python
python -m unittest discover -s sdk/python/tests -v
python sdk/python/boundary_sdk/__init__.py
```

## Try to Break It

Found a bypass in `simple-select-v2` SQL parsing, IPv4/IPv6 SSRF parsing, or dot-path filtering? Drop a reproduction case against [conformance/run.ts](conformance/run.ts) (see [SECURITY.md](SECURITY.md) for private disclosures). Every confirmed bypass goes straight into the conformance suite.

## Honest Scope & Limitations

See [SECURITY.md](SECURITY.md) and [ARCHITECTURE.md](ARCHITECTURE.md) for details:
- **In-process guard, not a kernel sandbox:** Governs tool, SQL, and HTTP seams inside Node.js or Python. Keep using containers/microVMs for OS-level isolation.
- **Intentional SQL subset:** Supports single-table `SELECT` (`simple-select-v2`) and fails closed on `JOIN`s, CTEs, subqueries, and SQL functions. Pair with PostgreSQL RLS for defense in depth.
- **Single-node persistence out of the box:** `JsonFileBoundaryStore` and `MemoryBoundaryStore` cover single-node state via the synchronous `BoundaryStore` contract; `AsyncBoundaryStore` is exported as a reference interface for external multi-replica Postgres/Redis implementations (not yet wired into the sync engine).

## License

Apache-2.0. See [LICENSE](LICENSE).
