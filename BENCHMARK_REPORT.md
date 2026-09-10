# BENCHMARK_REPORT — v0.4 (bench-v0.3 runner)

Date: 2026-09-10 · Runner: win32, Node v24.18.0, localhost · Commit: working-tree (see `docs/benchmarks/baseline.json` for raw artifact).

Methodology: `performance.now()`, 100 warmup, n=2000 (policy/transform/filter), n=500 (receipt/full), 50× concurrency smoke. Sorted p50/p95/p99 + mean/max. See `docs/benchmarks/METHODOLOGY.md`.

| Dim | p50 | p95 | p99 | Verdict vs gate |
|---|---|---|---|---|
| policy eval | ~0.005ms | ~0.011ms | ~0.055ms | PASS (<1ms) |
| query transform | ~0.0014ms | ~0.0043ms | ~0.011ms | PASS |
| response filter | ~0.0006ms | ~0.0013ms | ~0.0028ms | PASS |
| receipt sign (Ed25519) | ~0.092ms | ~0.166ms | ~0.27ms | PASS (<1ms) |
| full request | ~0.123ms | ~0.206ms | ~0.49ms | PASS (<5ms) |
| large policy (300 rules) | ~0.35ms | ~0.53ms | ~0.80ms | informational (no gate) |
| large response (2000 nested rows) | ~0.80ms | ~1.26ms | ~1.87ms | informational (no gate) |
| concurrency 50× | ~9.2ms total | — | — | smoke PASS |
| memory | RSS ~61MB, heap ~7.3MB | — | — | informational |

Overhead source: receipt signing dominates (~75% of full-request). Policy+transform are negligible.

Limitations: single-machine micro-benchmark, no large-policy (10k rules)/large-response (100k rows)/large-capability-graph dims yet; no cold-start isolation; Windows numbers — CI (ubuntu-latest) is the reference gate. No cherry-pick: full JSON in `docs/benchmarks/baseline.json`.

Reproduce: `npm run build && npm run benchmark`.
