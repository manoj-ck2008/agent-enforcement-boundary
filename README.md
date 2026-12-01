# Agent Enforcement Boundary

![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Tests](https://img.shields.io/badge/tests-88%20passing-success)
![Conformance](https://img.shields.io/badge/attack%20conformance-19%2F19-success)
![Node](https://img.shields.io/badge/node-%3E%3D20-339933?logo=node.js)

> **Authorize the data and side effects, not just the tool call.**

A **zero-runtime-dependency**, local-first TypeScript/Node.js runtime (with an experimental Python SDK) that sits in front of your AI agent's MCP tools, SQL queries, and outbound HTTP calls.

Most agent guardrails stop at *"may this agent call `customer.search`?"* Real production failures happen one step later: `SELECT *` leaking `ssn` columns, nested JSON metadata leaking PII back into the LLM context window, prompt-injected `UNION SELECT` queries, or outbound `fetch()` hitting AWS metadata (`169.254.169.254`) or hex loopback (`0x7f.0.0.1`).

```
AGENT / MCP TOOL CALL
  ▼
BOUNDARY (pre-execution)
  ├── 1. Identity & Policy   -> default-deny, forbid-wins, purpose + classification checks
  ├── 2. SQL Narrowing       -> SELECT * -> SELECT id,name,status WHERE tenant='acme' LIMIT 25
  │                             (blocks UNION, JOIN, sub-SELECT, comments, OR tautologies)
  ├── 3. SSRF & Egress Gate  -> blocks 169.254.169.254, hex/octal/int loopback, raw auth headers
  ▼
TOOL / DB / FETCH EXECUTOR (never invoked on denial or invalid SQL)
  ▼
BOUNDARY (post-execution)
  ├── 4. Recursive Filter    -> strips unauthorized nested keys from objects and arrays
  ├── 5. Effect Ledger       -> authorize -> reserve -> execute -> verify -> commit (idempotent)
  └── 6. Signed Receipt      -> SHA-256 input/output hashes + Ed25519 signature with expiry
```

---

## Try the Live Attack Demo in 10 Seconds

Zero databases, zero API keys, zero setup:

```bash
git clone https://github.com/manoj-ck2008/agent-enforcement-boundary.git
cd agent-enforcement-boundary
npm install
npm run demo
```

It executes 4 live scenarios and proves that blocked calls never touch your handlers, DB executor, or network `fetch`:
1. **`guardTool` (`customer.search`)**: strips nested `profile.ssn` and `internal_notes` before returning data to the LLM, then verifies the Ed25519 receipt.
2. **`guardTool` (`customer.export`)**: denied by forbid-wins rule (`handler calls = 0`).
3. **`guardQuery` (`SELECT *` vs. `UNION` injection)**: narrows `SELECT *` to tenant-scoped `SELECT id, name, status ... LIMIT 25`, then blocks `WHERE 1=1 UNION SELECT ...` before DB execution (`DB calls = 0`).
4. **`guardFetch` (SSRF defense)**: blocks `http://169.254.169.254/latest/meta-data/` and `http://0x7f.0.0.1:8080/admin` before any `fetch` call (`fetch calls = 0`).

---

## Drop-In TypeScript SDK (`createBoundary`)

Wrap any MCP tool handler, SQL executor, or outbound `fetch` in a few lines:

```ts
import { createBoundary } from 'agent-enforcement-boundary';

const boundary = createBoundary({
  policy: {
    policy_version: 'prod-v1',
    default_deny: true,
    on_error: 'deny',
    rules: [
      {
        id: 'support-search',
        permit: true,
        principal: 'support-agent',
        operation: 'customer.search',
        when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
        transform: { max_rows: 25, allowed_fields: ['id', 'name', 'status', 'profile'] },
        effects: 'READ',
      },
      {
        id: 'support-sql',
        permit: true,
        principal: 'support-agent',
        operation: 'db.query',
        when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
        transform: { max_rows: 25, allowed_fields: ['id', 'name', 'status'] },
        effects: 'READ',
      },
      {
        id: 'crm-webhook',
        permit: true,
        principal: 'support-agent',
        operation: 'http.post',
        when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
        egress: { allowed_destinations: ['api.crm.example.com'] },
        effects: 'SEND',
      },
    ],
  },
});

// 1. Guard an MCP / LLM tool handler (strips nested keys not in allowed_fields)
const toolResult = await boundary.guardTool(
  {
    tool: 'customer.search',
    principal: 'support-agent',
    tenant: 'acme',
    purpose: 'customer-support',
    args: { query: 'Alice' },
  },
  async (args) => db.findCustomers(args),
);

// 2. Narrow SQL before it hits Postgres/SQLite (blocks UNION, JOIN, subqueries, OR 1=1)
const queryResult = await boundary.guardQuery(
  {
    principal: 'support-agent',
    tenant: 'acme',
    purpose: 'customer-support',
    sql: 'SELECT * FROM customers;',
  },
  (effectiveSql) => pool.query(effectiveSql).then((r) => r.rows),
);

// 3. Guard outbound HTTP against SSRF, raw credential headers, and unlisted domains
const httpResult = await boundary.guardFetch({
  method: 'POST',
  url: 'https://api.crm.example.com/tickets',
  body: { ticketId: 'T-42' },
  principal: 'support-agent',
  tenant: 'acme',
  purpose: 'customer-support',
});

// 4. Verify cryptographic receipt offline
const isValid = boundary.verifyReceipt(toolResult.receipt);
```

---

## What It Enforces

| Layer | Guarantee | Implementation |
| :--- | :--- | :--- |
| **Authorization** | Default-deny, forbid-wins, fail-closed `on_error`, explicit `require_approval` blocking | `core/policy.ts`, `core/engine.ts` |
| **SQL Narrowing** | `simple-select-v1` parser gate: projects allowed columns, clamps `LIMIT`, injects tenant predicate; denies `UNION`, `JOIN`, sub-`SELECT`, comments, and `OR` literal tautologies | `core/transform.ts` |
| **Response Filtering** | Recursive deep-key stripping across nested objects and arrays (depth cap 32, fail-closed) | `core/transform.ts` |
| **SSRF & Egress** | Blocks metadata IPs (`169.254.169.254`), decimal/octal/hex loopback (`0x7f.0.0.1`, `2130706433`), private RFC1918, URL credentials, raw `Authorization`/`Cookie`/`X-API-Key` headers, and unlisted destinations | `adapters/http.ts`, `core/engine.ts` |
| **Delegation** | Child capabilities cannot widen parent fields, row limits, temporal windows, or effects | `core/capability.ts`, `adapters/a2a.ts` |
| **Effects & Receipts** | Idempotent effect ledger (`authorize -> reserve -> execute -> verify -> commit`) + Ed25519 receipts with 24h expiry | `core/effects.ts`, `core/receipts.ts` |

---

## CLI & Python SDK

### CLI Commands
```bash
npm run build
node ./dist/cli/cli.js init
node ./dist/cli/cli.js run examples/demo/policy.json examples/demo/request.json
node ./dist/cli/cli.js simulate examples/demo/policy.json examples/demo/request.json --json
node ./dist/cli/cli.js policy lint examples/demo/policy.json
node ./dist/cli/cli.js policy test examples/demo/policy.json examples/demo/policy-tests.json
node ./dist/cli/cli.js doctor
```

### Python SDK (`sdk/python/boundary_sdk`)
Experimental Python mirror (`evaluate`, `narrow_select`, `filter_rows`, `is_attenuated`, `policy_hash`) verified against the TypeScript contract tests:
```bash
python3 sdk/python/boundary_sdk/__init__.py
```

---

## Verification & Performance

Run the full verification suite locally:

```bash
npm run lint         # TypeScript strict type-check
npm test             # 88 unit & integration tests across 25 suites
npm run conformance  # 19/19 attack conformance cases (L0-L6)
npm run benchmark    # Micro-benchmark with p50/p95/p99 latencies
```

Measured local benchmark (`win32`, Node v26.13.0, `npm run benchmark`):
- Policy evaluation: **~0.031 ms p99** (CI gate `< 1 ms`)
- SQL query transform: **~0.0064 ms p99** (CI gate `< 1 ms`)
- Full request (incl. Ed25519 signing): **~1.65 ms p99** (CI gate `< 5 ms`)

---

## Honest Limitations

See [THREAT_MODEL.md](THREAT_MODEL.md) and [docs/security/LIMITATIONS.md](docs/security/LIMITATIONS.md).
- Provides **embedded-library assurance** (process/OS/kernel isolation and DNS-rebinding/redirect protection at the OS socket layer are outside an embedded JS library's boundary).
- SQL narrowing covers a single-statement PostgreSQL `SELECT` subset (`simple-select-v1`) and intentionally fails closed on complex queries.
- No Cedar or Rego policy importer yet; policies use the native JSON rule format.

---

## License

Apache-2.0. See [LICENSE](LICENSE).
