# DEEP-DIVE AUDIT V04 — full-scope, evidence-backed (2026-09-10)

Method: 3 parallel audit agents (core / adapters-CLI-SDK / specs-docs-ops) + maintainer spot-verification of EVERY Critical/High claim against source before synthesis. Disposition: CONFIRMED (fixed in P0 unless noted), DOWNGRADED (real but lower severity), REJECTED (wrong). Baseline: v0.3.0, tests 50/50, corpus 19/19.

## 1. CONFIRMED Critical (all fixed in P0 tranche 1)

| ID | Location | Evidence | Impact | Fix → plan |
|---|---|---|---|---|
| F01 | `core/capability.ts:66` | `if (!child\|\|(!child.not_before&&!child.not_after)) return true;` — unbounded child vs bounded parent returns true | Temporal privilege widening passes I3 gate | `V04-01`: bounded parent + unbounded child → false |
| F02 | `core/capability.ts:32-53` | `isAttenuated` never compares `resource.type`, `operation.type`, `scope`, `rate`, `approval` | Delegated child pivots resource/operation and passes | `V04-01`: require narrowing on all five |
| F03 | `adapters/http.ts:20` | `PRIVATE_RE.test(u.hostname)` matches only `127./10./192.168./172.16-31.` strings | `localhost`, `0.0.0.0`, `::1`, decimal/octal/hex IP literals, DNS-rebinding, redirects bypass SSRF guard | `V04-02`: block loopback literal forms + `localhost`; documented residual (no fetch hook) |
| F04 | `core/engine.ts:128` | `session.ingest(normalized.classification, …)` — label is attacker-supplied; `backendRows` carry no labels | SECRET rows declared INTERNAL cross sink + filter | `V04-03`: `rowLabels[]` param, session = max(request, rows); adapters label where known |
| F05 | `core/policy.ts:79-83` + `core/engine.ts:106` | `on_error=allow` → `ALLOW + capability:null`; engine `if (sql && capability)` skips narrowing with raw SQL | Fail-open executes un-narrowed SQL + commits writes | `V04-04`: engine DENYs null capability (fail-closed, neutralizes the flag) |

## 2. CONFIRMED High (all fixed in P0 unless noted)

| ID | Location | Evidence | Fix → plan |
|---|---|---|---|
| F06 | `core/policy.ts:33` | `egress: { allowed_destinations: undefined }` always — destination policy unimplementable | `V04-05`: `rule.egress` plumbed + enforced |
| F07 | `core/transform.ts:40` | tautology regex catches only `OR 1=1`; `OR 'a'='a'`, `OR 2=2`, `OR TRUE` pass | `V04-06`: literal=lit​eral-after-OR detector |
| F08 | `core/state-machine.ts:38` | `if (to==='CANCELLED') return;` from ANY non-terminal — skips AUTHORIZED→FILTERED chain (spec I7) | `V04-07`: whitelist pre-commit states only |
| F09 | `core/engine.ts:79` | `resolveIdentity()` throws before any `go()` — stuck at RECEIVED, no INVALID/audit (spec: every transition audited) | `V04-07`: try/catch → `INVALID` + audit; allow RECEIVED→INVALID |
| F10 | `core/classification.ts:7` + `core/engine.ts:139` | `rank()` throws generic `Error` on unknown label; reachable via unvalidated `req.classification` at sink check (denies, but wrong type, no state, no audit) | `V04-07`: allowlist-validate in NORMALIZED → `INVALID`; `rank` throws `PolicyError` |
| F11 | `adapters/mcp.ts:30` | `idempotency_key` embeds `Buffer.byteLength(args)` — distinct args, same length → same key → effect aliasing | `V04-09`: sha256 of canonical args |
| F12 | `adapters/mcp.ts:24-25` | `tenant`/`purpose` passed raw, unbounded | `V04-09`: `validateTenant` + purpose charset/length |
| F13 | `adapters/a2a.ts:16` | `if (opts?.parentTenant && opts?.childTenant)` — omit either → cross-tenant check skipped | `V04-10`: require both (default-deny widen) |
| F14 | `cli/cli.ts:244` | `!/PRIVATE KEY/ \|\| includes('PRIVATE KEY')` is a tautology — doctor check can never fail | `V04-11`: replace with gitignore-hygiene check |
| F15 | `cli/cli.ts:44-47` | silent `writeFileSync('.boundary-keys.json')` — key sprawl, no 0600, no warning | `V04-11`: loud warning + 0600 best-effort + dev-only docs |
| F16 | `cli/cli.ts:100-176` | missing positionals → `readJson(undefined)` → exit 99 (undocumented); `inspect/scan/diff-policy` lack `--help` | `V04-11`: usage validation → exit 2 + complete help |
| F17 | `sdk/typescript/src/index.ts:1-11` | adapter surface absent (`mcpToRequest`, `validateMcpCall`, `pgNarrow`, `httpToRequest`, …) — parity claim false | `V04-12`: export full surface |
| F18 | `conformance/run.ts:47-55` | `catch → want==='deny' ? PASS` — any `TypeError` counts as a security deny | `V04-13`: assert `BoundaryError` codes per case |
| F19 | engine (new) | `makeAuditEvent`/`toOtelAttributes` have ZERO call sites — spec mandate "every transition audited" violated | `V04-14`: emit audit event on every `go()` |

## 3. CONFIRMED Medium (fixed in P0)

F20 receipt missing-`expires_at` verifies forever (`receipts.ts:45`) → strict-by-default + explicit opt-out · F21 human branch drops `delegated_from` (`identity.ts:22`) → propagate for all types · F22 `markUncertain` never called → wire into mid-flight-duplicate branch · F23 `declassify()` record-only, engine never reads it → enforce-or-document (documented: record-only, egress evaluates explicit policy; spec written) · F24 `validatePolicy` shape-thin (`policy.ts:92`) → strict shapes · F25 `allowPrivate` dropped at `httpToRequest` (`http.ts:39`) → thread through + document fetch-layer limit · F26 headers redacted-then-forwarded (`http.ts:30-45`) → deny `authorization`/`cookie`/`x-mcp-*` instead of forwarding · F27 effects heuristic `operation.includes('send')` (`policy.ts:34`, misfires e.g. `sender.search`) → explicit `rule.effects` with heuristic fallback + lint · F28 python tenant interpolation unescaped (`boundary_sdk:78`) → quote-escape parity with TS · F29 python `verify_receipt_offline` structural-only → `check_receipt_shape` + deprecated alias · F30 bench `Math.random/Date.now` IDs (`benchmark/run.ts:37,51`) → counter-seeded IDs · F31 `run` demo rows unlabeled (`cli.ts:160-162`), `wrap` language (`cli.ts:251-253`) → honesty notices.

## 4. DOWNGRADED / REJECTED

- D1 `classification_lte` "skippable" → DOWNGRADED to design-note: rules without `lte` match any label, but capability max defaults INTERNAL and egress backstops SECRET. No change.
- D2 `propagate([])→PUBLIC` → DOWNGRADED to note: unreachable in engine (always ≥1 ingest). No change.
- R1 `private:true contradicts SDK distribution` → REJECTED: SDKs are in-repo, unpublished. Note only.

## 5. Untested branches (now covered in P0 tests unless noted)

`on_error=allow` path · unbounded-child temporal · `RECOVERY_REQUIRED` mid-flight branch (new) · `CANCELLED` whitelist · RECEIVED→INVALID · missing-expiry verify · MCP length-collision · error-code assertions (P1: DNS-SSRF live, private-redirect, oversize-args E2E remain open).

## 6. Demo-only inventory (labeled, not removed)

CLI `run` fallback rows, `replay` synthetic `-replay-N` actions, `init` toy policy, bench synthetic workloads + `working-tree` commit, conformance ephemeral keys + in-memory policy, python `selftest` as parity. All now labeled DEMO in output/docs; prod equivalents tracked in IMPLEMENTATION_PLAN P1–P3.
