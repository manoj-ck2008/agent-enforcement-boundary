# Benchmark Methodology (bench-v1.0)

- Runner: `node ./dist/benchmark/run.js`; `performance.now()`, 100 warmup iterations (10-50 for large dims), `logLevel='silent'`, sorted percentiles (`p50`, `p95`, `p99`, `mean`, `max`).
- Dimensions: policy evaluation, SQL AST parse + narrow, dot-path response filter, Ed25519 receipt signing, full end-to-end request, 300-rule policy, 2000-row nested filter, 50x concurrency smoke, and RSS/heap memory.
- Environment recorded: Node version, platform, and commit reference.
- Raw JSON baseline lives in `docs/benchmarks/baseline.json` (never publish isolated numbers without baseline context).
- Reproduce: `npm run build && npm run benchmark`.

## Regression gate (CI)

Targets on reference runner (`ubuntu-latest`, Node 20/22/24): policy evaluation `p99 < 0.25 ms`, SQL transform `p99 < 0.50 ms`, full-request `p99 < 3.00 ms`.
See [REGRESSION_GATE.md](REGRESSION_GATE.md).
