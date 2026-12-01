# Architecture Specification

`agent-enforcement-boundary` enforces data-plane authorization and side-effect safety directly in front of resource executors (MCP tools, SQL databases, and outbound HTTP calls) with zero external runtime dependencies.

## 1. Execution Pipeline & State Machine

Every action governed by `BoundaryEngine` (`core/engine.ts`, `core/state-machine.ts`) moves deterministically through an 11-state happy path:

```text
RECEIVED
  -> IDENTIFIED         (validate principal, tenant, delegation lineage)
  -> NORMALIZED         (trim SQL, validate classification allowlist)
  -> AUTHORIZED         (evaluate policy, verify ApprovalToken if required, precheck egress)
  -> TRANSFORMED        (AST-parse SQL, prove no tautologies, narrow fields/limit/tenant, pre-reserve write effect)
  -> EXECUTING          (invoke wrapped handler/DB/fetch; skipped on pre-exec idempotency replay hit)
  -> OBSERVED           (propagate request + row classification labels via FlowSession)
  -> FILTERED           (dot-path recursive response filtering, masking, post-exec egress check)
  -> COMMITTING         (execute -> verify -> commit write effect + atomic snapshot)
  -> COMMITTED
  -> RECEIPTED          (sign Ed25519 receipt linked to prev_receipt_hash)
```

Terminal failure states (`DENIED`, `INVALID`, `POLICY_ERROR`, `TRANSFORMATION_ERROR`, `EXECUTION_ERROR`, `RESPONSE_POLICY_ERROR`, `EFFECT_COMMIT_ERROR`, `RECEIPT_ERROR`, `TIMEOUT`, `CANCELLED`, `RECOVERY_REQUIRED`, `UNKNOWN`) cannot transition further (`assertTransition`).

## 2. Zero-Dependency SQL AST Engine (`core/sql-ast.ts`)

Instead of regex sanitization or external parser trees, `core/sql-ast.ts` implements a dedicated lexer, recursive-descent parser, three-valued logic prover, and canonical AST serializer for the `simple-select-v2` grammar:

```ebnf
Statement      := "SELECT" [ "DISTINCT" ] Projection "FROM" TableRef
                  [ "WHERE" OrExpr ]
                  [ "ORDER" "BY" OrderItem ( "," OrderItem )* ]
                  [ "LIMIT" NonNegInt ]
                  [ "OFFSET" NonNegInt ]
                  [ ";" ] EOF ;

Projection     := "*" | TableAlias "." "*" | SelectItem ( "," SelectItem )* ;
SelectItem     := [ Ident "." ] Ident [ "AS" Ident ] ;
TableRef       := [ Ident "." ] Ident [ [ "AS" ] Ident ] ;
OrderItem      := [ Ident "." ] Ident [ "ASC" | "DESC" ] ;

OrExpr         := AndExpr ( "OR" AndExpr )* ;
AndExpr        := NotExpr ( "AND" NotExpr )* ;
NotExpr        := "NOT" NotExpr | Predicate ;
Predicate      := "(" OrExpr ")"
                | Operand CompOp Operand
                | Operand "IS" [ "NOT" ] ( "NULL" | "TRUE" | "FALSE" )
                | Operand [ "NOT" ] "IN" "(" ScalarOperand ( "," ScalarOperand )* ")"
                | Operand [ "NOT" ] "BETWEEN" Operand "AND" Operand
                | Operand [ "NOT" ] ( "LIKE" | "ILIKE" ) ScalarOperand
                | BoolLiteral ;
```

### Structural Rejections & Tautology Prover
- **Tokenizer rejections:** Inputs over `8192` bytes, inline/block comments (`--`, `/*`), backslash escapes inside string literals, dollar-quoting (`$$...$$`), and PostgreSQL casts (`::`).
- **Clause & construct rejections:** Multi-statement `;` anywhere after `Statement`, `UNION`/`INTERSECT`/`EXCEPT`, `JOIN` (including comma cross-joins), subqueries `(SELECT ...)`, `WITH` CTEs, `GROUP BY`/`HAVING`, `FOR UPDATE`, SQL function calls (`pg_sleep()`, `length()`), system schemas (`pg_catalog`, `information_schema`), system tables (`sqlite_master`, `pg_shadow`), and hidden system columns (`xmin`, `ctid`, `rowid`).
- **Three-valued AST prover (`evalExprTruth`):** Rejects any subtree evaluating to `true` (`1 < 2`, `NOT FALSE`, `'a' != 'b'`, `2 BETWEEN 1 AND 3`, `'x' IN ('x','y')`, `NULL IS NULL`, `id = id`, `c.id = id`, `NOT (id < id)`, `id BETWEEN id AND id`) and any constant-only predicate lacking column or parameter operands (`1 = 0`, `TRUE`).
- **Case-insensitive identifiers & table allowlists:** Enforces `allowed_tables`, `allowed_fields`, `allowed_filter_fields`, and `denied_fields` case-insensitively across `FROM`, `SELECT`, `WHERE`, and `ORDER BY` (blocking `SELECT id FROM admin_secrets` and `WHERE SSN LIKE '9%'`).
- **Canonical reconstruction:** AST nodes are serialized back into SQL with doubled-quote tenant escaping (`escapeSqlString`), aliased tenant predicates (`c.org_id = 'acme'`), clamped `LIMIT`, and preserved `ORDER BY` / `OFFSET`.

## 3. Dot-Path Recursive Response Filtering (`core/transform.ts`)

`filterRows` compiles allowlists in two modes:
- **Dot-path mode** (activated when any entry in `allowed_fields` contains `.`): bare keys match only at `depth === 0`; exact dot-paths (`profile.name`, `orders.total`) allow only the specified leaf paths and ancestor containers (including element-wise mapping across arrays), preventing sibling subtree key-name collisions (`internal_audit.name` is stripped). Wildcard suffixes (`profile.*`) permit all descendants under `profile`.
- **Flat compatibility mode** (no dots in `allowed_fields`): applies the key allowlist uniformly across nested objects and arrays.
- **Safety bounds:** Strips `__proto__`, `constructor`, and `prototype` unconditionally; strips subtrees exceeding `MAX_FILTER_DEPTH = 32`; replaces fields in `mask_fields` with `mask_value` (`'[REDACTED]'`).

## 4. CIDR, DNS-Rebinding, Redirect & Egress SSRF Gate (`core/net.ts`, `adapters/http.ts`)

- **IPv4 & IPv6 literal normalization:** Parses dotted-quad, short dotted (`127.1`), 32-bit decimal (`2130706433`), octal (`0177.0.0.1`), hex (`0x7f.0.0.1`), compressed IPv6 (`::1`, `fe80::1%eth0`), IPv4-mapped IPv6 (`[::ffff:127.0.0.1]`), IPv4-compatible IPv6, 6to4 (`2002::/16`), NAT64 (`64:ff9b::/96`), and strips trailing DNS dots (`localhost.`).
- **Reserved ranges denied by default:** `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT + `100.100.100.200`), `127.0.0.0/8`, `169.254.0.0/16` (IMDS `169.254.169.254` & ECS `169.254.170.2`), `172.16.0.0/12`, `192.168.0.0/16`, `198.18.0.0/15`, `224.0.0.0/4`, `240.0.0.0/4`, plus IPv6 `::/128`, `::1/128`, `fc00::/7`, `fe80::/10`, `ff00::/8`, and `.internal` / `.local` / `.localhost` hostnames.
- **Post-policy DNS-rebinding protection (`resolveAndCheckSsrf`):** Runs *after* policy authorization and egress destination checks (preventing pre-policy DNS exfiltration), resolves hostnames via `node:dns/promises`, and validates every returned A/AAAA record before `globalThis.fetch` connects.
- **Manual redirect control:** `guardFetch` sets `redirect: 'manual'`. When `followRedirects: true` is opted in, each redirect hop (up to 5) re-runs SSRF validation, DNS checks, and capability `egress.allowed_destinations` checks while stripping headers on cross-origin hops.

## 5. Pre-Execution Effect Ledger (`core/effects.ts`)

Write-class effects (`WRITE`, `SEND`, `DELETE`, `EXECUTE`, `DEPLOY`, `PAY`, `MUTATE`) reserve their `idempotency_key` + `request_fingerprint` (`sha256` over principal, tenant, resource, operation, SQL, and args) **before** `executor()` runs:
- **Duplicate replay (`COMMITTED` + matching fingerprint):** Returns cached filtered output (`replayed: true`) without invoking `executor()` again.
- **Payload-mutated replay (`COMMITTED` + mismatched fingerprint):** Throws `EffectError`.
- **Concurrent in-flight duplicate (`RESERVED`):** Rejects the second caller with `EffectError` without corrupting the active holder's record.
- **Persistence & pluggable `BoundaryStore` (`core/store.ts`):** Bounded LRU + TTL (`10,000` entries, `24h` default) with `MemoryBoundaryStore` (default) and `JsonFileBoundaryStore` (atomic `tmp` + `rename`) persisting effects, consumed approval nonces, and receipt hash-chain heads across process restarts.

## 6. Cryptographic Approvals & Receipt Hash-Chains (`core/approval.ts`, `core/receipts.ts`)

- **Approval tokens (`I5`):** `createApprovalToken` signs `{ approval_id, approver, principal, tenant, resource, operation, input_hash, policy_hash, issued_at, expires_at }` with Ed25519. `BoundaryEngine` verifies signature, expiry, identity, policy hash, exact `input_hash`, and single-use `approval_id` nonce uniqueness before execution.
- **Receipt chains (`I6`):** Every signed `Receipt` includes `sequence` and `prev_receipt_hash` (`null` for `sequence: 0`, `sha256(canonicalize(prevReceipt))` thereafter), verifiable offline with `verifyReceiptChain`.
