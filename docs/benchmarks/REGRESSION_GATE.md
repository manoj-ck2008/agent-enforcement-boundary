# REGRESSION GATE (binding)

Gated dimensions (CI enforced): `policy_evaluation_ms.p99 < 0.25 ms`, `query_transform_ms.p99 < 0.50 ms`, and `full_request_ms.p99 < 3.00 ms`.

- CI (`.github/workflows/ci.yml`) asserts `b.gates.policy_p99_lt_0_25ms && b.gates.transform_p99_lt_0_50ms && b.gates.full_p99_lt_3_00ms` and fails the build if any gate turns `false`.
- Informational dimensions (large policy, large response, concurrency, memory) are recorded without blocking CI; a >20% regression against `docs/benchmarks/baseline.json` requires justification in the PR.
- Raw JSON baseline and conformance artifacts live in `docs/benchmarks/` (`baseline.json`, `conformance-v1.0.json`).
- Windows (`win32`) local numbers are development signals; CI (`ubuntu-latest`) is the binding gate.
