# Changelog

## Unreleased (post-1.0.0 hardening)

### Security & Hardening
- **SQL AST prover & quoting parity (`core/sql-ast.ts`, `sdk/python/boundary_sdk/sql_ast.py`):** Closed `<= OR >=`, overlapping numeric range (`> 1 OR < 2`), `IN/NOT IN`, and `BETWEEN/NOT BETWEEN` tautology gaps; rejected unknown qualified wildcards (`SELECT other.*`); preserved quoted/reserved identifiers on serialization; blocked quoted system columns (`"xmin"`) in Python `WHERE`.
- **Core TS hardening (`core/engine.ts`, `core/policy.ts`, `core/capability.ts`, `core/transform.ts`, `core/approval.ts`, `core/store.ts`):** Completed mask-only policy support in `BoundaryEngine.execute()`; blocked scientific-notation string bypasses (`"1e4"`) on numeric forbid rules; failed closed on missing `classification` against `classification_lte`; added strict finite/non-circular `canonicalize`; bounded nested array recursion depth and stripped non-plain objects (`Map`/`Set`) inside wildcards; closed `egress` drop, case-insensitive `allowed_fields`, wildcard narrowing, and unknown classification gaps in `isAttenuated`; bound `purpose`, `destination`, and `classification` in `ApprovalToken`; avoided burning single-use approval nonces when SQL transform fails; stopped FIFO-evicting unexpired consumed approvals; used unique temp filenames and schema validation on `JsonFileBoundaryStore`; normalized redirect/egress hosts and denied `proxy-authorization`/`x-auth-token` headers; included SQL `$1` parameter values in `guardPgPool` request args and effect fingerprints.
- **Python SDK parity closure (`sdk/python/boundary_sdk/__init__.py`):** Ported `match_glob`, `resource`, `when.tenant`, `when.args`, policy/identity validation, `verify_receipt_chain`, and HTTP method/header/body guards; closed empty-list (`allowed_fields: []` / `allowed_tables: []`) and double-unknown classification bypasses in `is_attenuated`; preserved `None` leaves and bounded nested array depth in `filter_rows`; filtered mixed arrays in `guard_tool`; committed/replayed write effects in `guard_query`; closed IPv4-compat/SIIT/Teredo checks in `check_ssrf`.

### Added & Fixed
- **CLI & visual diagnostics (`cli/cli.ts`, `cli/visualize.ts`):** Fixed empty `--rows []` demo substitution, missing explicit `--key` silent keygen, consumer/container-cwd `doctor`, `--flag=value` parsing, `scan` exit code, `replay` verification, runner double-execution (`benchmark`/`conformance`/`demo`), and `config.ts` `'silent'` log level; added XSS-safe offline `boundary inspect <file> --html` trace/receipt visualizer and `boundary policy diff <a> <b> --impact` blast-radius diff.
- **Packaging & CI:** Exported `./a2a`, `toOtelAttributes`, and `diffPoliciesWithImpact`; fixed `GuardedToolMap` promise-returning types for wrapped sync tools; added `sdk/python/README.md` for standalone builds; bundled `examples/demo/*.json`; synced `package-lock.json` (`1.0.0`, `node >= 20`); removed stale `console` tsconfig exclude; expanded CI to Python `3.10`/`3.12`/`3.13`, `pip install --no-build-isolation --no-deps ./sdk/python`, and packaged `boundary doctor`.
- **Verification:** Expanded conformance suite from `72/72` to `79/79` vectors, TypeScript suite from `143` to `153` tests across `40` suites, and Python suite from `8` to `11` tests with shared `tests/fixtures/core-parity.json`.

## 1.0.0 (2026-12-01)

Production-hardened v1.0 release (0 runtime dependencies) replacing regex/prototype shortcuts with an AST parser, CIDR/DNS SSRF defense, pre-execution idempotency, cryptographic human approvals, hash-chained receipts, structural ecosystem adapters, and a Python Core SDK (beta).

### Added
- **Zero-dependency SQL AST engine (`core/sql-ast.ts`):** Hand-written lexer, recursive-descent `simple-select-v2` parser, three-valued tautology/constant prover (`evalExprTruth`, covering qualifier-mismatches, negated irreflexive comparisons, reflexive `BETWEEN`, and complementary comparison disjuncts such as `id = 1 OR id != 1`, `id < 5 OR id >= 5`, `LIKE`/`NOT LIKE` including flipped operands), case-insensitive identifier matching, `allowed_tables`, blind side-channel column guard (`allowed_filter_fields`, `denied_fields`), configurable `tenant_field`/`tenant_mode`, and canonical AST serializer.
- **Dot-path recursive filter & masking (`core/transform.ts`):** Exact dot-paths (`profile.name`, `orders.total`), subtree wildcards (`profile.*`), deterministic field masking (`mask_fields`), and `__proto__`/`constructor`/`prototype` stripping.
- **Hardened CIDR, DNS-rebinding & redirect SSRF gate (`core/net.ts`, `adapters/http.ts`):** Full 32-bit IPv4 and 128-bit IPv6 parsing (`[::ffff:127.0.0.1]`, `[fe80::1]`, `[fd00::1]`, 6to4 `2002::/16`, NAT64 `64:ff9b::/96`, trailing-dot FQDNs, ECS `169.254.170.2`, CGNAT `100.64.0.0/10`), post-authorization `node:dns/promises` lookup guard (`resolveAndCheckSsrf`), `redirect: 'manual'` default with per-hop re-validation, and fail-closed default HTTP egress allowlist enforcement.
- **Pre-execution Effect Ledger & `BoundaryStore` (`core/effects.ts`, `core/store.ts`, `core/engine.ts`):** Reserves write effects and binds payload fingerprints *before* calling wrapped executors; serves cached filtered outputs (`replayed: true`) and fresh `Response` clones on matching retries, rejects payload-mutated key reuse, blocks concurrent in-flight duplicates without corrupting active holders, and persists effects, consumed approval nonces, and receipt chain heads via `JsonFileBoundaryStore`.
- **Policy Predicates, Linear Glob & MCP Guard (`core/policy.ts`, `adapters/mcp.ts`):** Added `resource`, `when.tenant`, `when.args` predicates (`gt`, `gte`, `lt`, `lte`, `eq`, `ne`, `in`), linear `O(n+m)` ReDoS-free `matchGlob` (`billing.*`), explicit-opt-in write idempotency, MCP mask-only enforcement (`mask_fields` without `allowed_fields`), embedded `content[].resource.text` JSON filtering/masking, and fail-closed `nonJsonTextPolicy` denial for plain text, `resource.blob`, and non-text blocks (`image`, `audio`).
- **Fail-Closed Capability Attenuation (`core/capability.ts`):** Enforces independent `not_before`/`not_after` bounds (rejecting unparseable timestamps and `cb > ca`), `purpose.id` equality, `parent.resource.scope` exact-key preservation, case-insensitive `denied_fields`/`mask_fields` supersets, and bounded `allowed_filter_fields` subsets.
- **Cryptographic Human Approval Tokens (`core/approval.ts`):** Ed25519-signed, single-use, time-bounded `ApprovalToken` bound to exact `input_hash` and `policy_hash`.
- **Receipt Hash-Chains & Quiet Telemetry (`core/receipts.ts`, `core/logger.ts`):** Receipts carry `sequence` and `prev_receipt_hash` verifiable via `verifyReceiptChain`; `createBoundary()` defaults to `logLevel: 'silent'` with structured `onAuditEvent` callbacks.
- **Structural Ecosystem Adapters:** `createMcpToolGuard` (`adapters/mcp.ts`), `guardPgPool` (`adapters/postgres.ts`), `guardToolMap` / `boundary.guardTools` (`adapters/ai-sdk.ts`), and subpath exports (`./mcp`, `./postgres`, `./http`, `./ai-sdk`, `./sql`).
- **Python Core SDK (beta) (`sdk/python/`):** `pyproject.toml`, recursive-descent `sql_ast.py` (with complementary comparison tautology closure), `ipaddress` CIDR `check_ssrf`, dot-path `filter_rows`, fail-closed `is_attenuated`, and `Boundary` runtime (`guard_tool`, `guard_query`, `guard_fetch` with HMAC-SHA256 receipts), verified by 8 unit tests (`test_boundary_sdk.py`) and built-in selftests.
- **72-Vector L0-L7 Conformance & 143-Test Verification (`conformance/run.ts`, `tests/`):** 143 TypeScript tests across 39 suites plus 72/72 L0-L7 conformance vectors covering authz/ReDoS globs, SQL AST/side-channels/table escapes/complementary tautologies, dot-path & MCP resource filtering, IPv4/IPv6/6to4/DNS/redirect SSRF, delegation attenuation drops, pre-exec effects, approvals, and receipt chains.

### Removed
- Consolidated 24 stub markdown/placeholder files (`rfcs/`, `console/`, `spec/`, micro-ADRs) into `CONTEXT.md`, `ARCHITECTURE.md`, `SECURITY.md`, and `CONTRIBUTING.md`.

## 0.4.0 (2026-09-10)
- P0 enforcement integrity closure (attenuation closure, SSRF literals, row-label trust, null-cap DENY, strict receipt expiry).

## 0.3.0 (2026-09-10)
- Recursive response filtering, atomic effect snapshots, config schema validation.

## 0.2.0 (2026-09-10)
- Hardening pass, 14-check policy linter, attack corpus L0-L6.

## 0.1.0 (2026-09-10)
- Initial enforcement primitive.
