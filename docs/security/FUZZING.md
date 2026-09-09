# Fuzzing (v0.2 seeds + budgets)

Surfaces: capability parser, policy parser, request normalizer, query transformer, MCP messages, HTTP inputs, receipt parser/verifier, state transitions, serialization.

Current: deterministic seed corpus in `tests/hardening.test.ts` (UNION/JOIN/subquery/tautology/oversize/control-char/wildcard) + `conformance/run.ts` attack cases. Minimized repros are the test assertions themselves.

Budgets (CI): 0 dedicated fuzz minutes (v0.2); PRs touching `transform.ts`/`policy.ts`/`receipts.ts` MUST add seed cases. v0.3: 10min `fast-check` property run + `jsfuzz` parser run, corpus in `tests/fuzz/corpus/`.

Property invariants (executable now): `narrow ⊆ allow`, `filtered ⊆ authorized`, `child ⊆ parent`, `invalid transitions = 0`, `forgery = false`. See `tests/hardening.test.ts` §property seeds.
