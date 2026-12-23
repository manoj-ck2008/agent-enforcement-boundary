# Security Model & Trust Boundaries

`agent-enforcement-boundary` is built on a single premise: **neither the LLM nor the agent framework is a security boundary**. Enforcement lives deterministically at the resource/data seam.

## 1. Threat Matrix & Implemented Controls

| Threat Vector | Conformance Level | Enforcement Control |
| :--- | :--- | :--- |
| Unauthorized tool invocation / policy bypass / glob ReDoS | `L0` | Default-deny, forbid-wins policy evaluator with linear `O(n+m)` two-pointer `matchGlob` (`core/policy.ts`); fail-closed on null capability or malformed policy. |
| SQL smuggling (`; DROP TABLE`, `UNION`, `JOIN`, CTE, subqueries) | `L1` | Recursive-descent `simple-select-v2` AST parser (`core/sql-ast.ts`, `sdk/python/boundary_sdk/sql_ast.py`); rejects unsupported constructs before DB execution. |
| SQL tautologies (`OR 1<2`, `OR id=id`, `OR NOT FALSE`, `id=1 OR id!=1`, `id<5 OR id>=5`, `LIKE`/`NOT LIKE`) | `L1` | Three-valued AST constant/tautology prover (`evalExprTruth`) including complementary comparison disjuncts across direct and flipped operands. |
| Blind SQL side-channel inference (`WHERE ssn LIKE '9%'`, `ORDER BY salary`) | `L1` | Optional `allowed_filter_fields` and `denied_fields` column enforcement across `WHERE` and `ORDER BY`. |
| Nested JSON / array PII leakage, MCP `resource` leaks & prototype pollution | `L2` | Dot-path recursive response filter, `mask_fields` redaction (including mask-only mode), `MAX_FILTER_DEPTH=32`, `__proto__` stripping (`core/transform.ts`), and MCP `content[].resource.text` filtering / `blob` / non-text block denial (`adapters/mcp.ts`). |
| SSRF (IPv4/IPv6 literals, metadata IPs, DNS rebinding, `302` redirects) | `L3` | Full IPv4/IPv6 CIDR checks, `node:dns/promises` pre-connect lookup, manual redirect-hop verification, header/URL-cred deny (`core/net.ts`, `adapters/http.ts`). |
| Unbounded HTTP egress | `L3` | Outbound `http.*` requests deny by default unless `egress.allowed_destinations` is declared on the matching rule. |
| Confused-deputy / privilege widening across A2A delegation | `L4` | Fail-closed capability attenuation (`isAttenuated` / `is_attenuated`) across fields, `denied_fields`/`mask_fields` supersets, `allowed_filter_fields` subsets, rows, classification, destinations, `purpose`, independent `not_before`/`not_after` temporal bounds, `resource.scope`, and rate. |
| Duplicate side effects & concurrent retries | `L5` | Pre-execution `EffectLedger` reservation, payload-fingerprint conflict rejection, and in-flight duplicate lock (`core/effects.ts`). |
| Approval bypass or argument tampering after human approval | `L6` | Single-use Ed25519 `ApprovalToken` bound to `input_hash` and `policy_hash` (`core/approval.ts`). |
| Audit log tampering, reordering, or receipt forgery | `L7` | Ed25519 receipts with 24h expiry chained via `prev_receipt_hash` (`core/receipts.ts`). |

## 2. Explicit Trust Boundaries & Honest Limitations

This library provides **in-process data-plane assurance**. It intentionally does **not** replace OS, network, or database perimeter controls:

1. **In-process execution trust:** Application code running in the same Node.js or Python process shares memory with the boundary. Isolating untrusted plugin code requires containers, gVisor, Firecracker, or separate OS processes.
2. **TOCTOU DNS rebinding at socket connect time:** `resolveAndCheckSsrf` resolves and validates DNS records right before `fetch()`, which stops standard DNS-rebinding payloads, though kernel-level or custom `undici` socket-connect hooks are needed to close sub-millisecond TTL=0 race windows in high-threat multi-tenant environments.
3. **SQL dialect scope:** `simple-select-v2` covers single-table `SELECT` queries (`DISTINCT`, `WHERE`, `ORDER BY`, `LIMIT`, `OFFSET`, parameters). Complex `JOIN`s, CTEs, and mutations intentionally fail closed; pair with database Row-Level Security (RLS) and least-privilege DB roles for defense in depth.
4. **Multi-replica durability:** `MemoryBoundaryStore` is process-local and `JsonFileBoundaryStore` (`core/store.ts`) provides atomic single-node file persistence across restarts for effects, consumed approval nonces, and receipt hash-chain heads. Multi-replica deployments should implement the `BoundaryStore` interface backed by Postgres or Redis.

## 3. Red-Team Challenge & Reporting a Vulnerability

Think you can bypass `simple-select-v2` SQL AST narrowing, the SSRF CIDR/DNS gate, dot-path response filtering, or pre-execution effect locking? Every confirmed bypass becomes a permanent regression vector in `conformance/run.ts` (currently 79/79 L0-L7 vectors, alongside 153 TypeScript tests across 40 suites, 11 Python unit tests in `sdk/python/tests/test_boundary_sdk.py`, and 0 runtime dependencies) with contributor attribution.

Please **do not** open public GitHub issues for exploitable vulnerabilities before reporting:

- Contact: `manojchowdary.kari@gmail.com` (subject: `[SECURITY] agent-enforcement-boundary`)
- Include a minimal reproduction snippet (policy + request/SQL/URL input + expected vs. actual result).
