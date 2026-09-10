# REGRESSION GATE (binding)

Gated dims (reference runner ubuntu-latest, Node 24): policy p99 < 1ms · transform p99 < 1ms · filter p99 < 1ms · full-request p99 < 5ms · receipt p99 < 1ms.

- CI enforces the gate (`.github/workflows/ci.yml`): any gated dim regressing beyond its threshold fails the build.
- Informational dims (large-policy, large-response, concurrency, memory) are recorded, not gated — a >20% regression vs `docs/benchmarks/baseline.json` requires a justification comment in the PR, not a failure.
- Baselines update ONLY with explicit justification in the PR (new hardware, intentional cost with security rationale). Raw JSON artifacts live in `docs/benchmarks/` (`baseline.json`, `conformance-vX.json`).
- win32 numbers in reports are development signals; the gate binds on the reference runner.
