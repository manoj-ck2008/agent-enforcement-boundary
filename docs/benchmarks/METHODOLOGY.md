# Benchmark Methodology (bench-v0.2)

- Runner: `node ./dist/benchmark/run.js [--json]`; `performance.now()`, 100 warmup iterations, n=2000 (policy/transform/filter), n=500 (receipt/full), 50× concurrency smoke.
- Dims: policy-only, transform-only, filter-only, receipt-sign, full-request (policy+narrow+filter+receipt), concurrency 50×, RSS/heap.
- Environment recorded: Node version, platform, `GIT_COMMIT` (set in CI), input sizes, concurrency, warmup, statistical method (sorted p50/p95/p99 + mean/max).
- Raw JSON is the artifact — never publish isolated numbers. Store under `docs/benchmarks/results/<commit>.json`.
- Reproduce: `npm run build && npm run benchmark`.

## Regression gate (CI)

Targets on reference runner (ubuntu-latest, Node 24): policy p99 < 1ms, transform p99 < 1ms, filter p99 < 1ms, full-request p99 < 5ms, receipt p99 < 1ms.
Fail CI if any dim regresses >20% vs `docs/benchmarks/baseline.json` (update baseline only with justification in PR).
See `REGRESSION_GATE.md`.
