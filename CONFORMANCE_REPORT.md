# CONFORMANCE_REPORT — v0.3 (conformance-v0.3, 19 cases, L0–L6)

Runner: `node ./dist/conformance/run.js [--json]` · Raw: `docs/benchmarks/conformance-v0.3.json` · Result: **19/19 PASS** (2026-09-10, win32).

Levels: L0 basic-authz (allow/export/approval/unknown-principal), L1 request-transform (narrow/UNION/JOIN/tenant), L2 response-filter + egress (ssn filter, nested/array leak stripped, SECRET→external, cross-purpose), L3 info-flow/transport (SSRF, tool-identity), L4 delegation (widening denied), L5 effect-safety (read replay binds; write replay binds same effect, no duplicate commit), L6 crypto-evidence (forgery fails).

Each case: `{id, level, category, severity, want: pass|deny}`. Deny-cases assert fail-closed; pass-cases assert narrowing/filter/tenant/receipt properties.

Gaps vs §78–79: external-implementation runner (versioned adapter contract + machine-readable spec) is DESIGNED not built; benchmark is self-measured, not neutral third-party. No false claim: this suite measures THIS implementation; portability harness is v0.3.

Reproduce: `npm run build && npm run conformance`.
