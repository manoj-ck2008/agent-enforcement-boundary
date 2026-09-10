# Adapter Protocol (normative)

Version: 0.4.0. Every adapter MUST: validate inputs (charset/length/bounds) · use UUID action IDs · content-hash idempotency keys (never lengths) · enforce SSRF rules at request-build time · deny credential headers (broker only) · filter untrusted output through capability allowlists · surface typed `BoundaryError`s · never bypass the state machine.

## Per-adapter contracts

- **MCP**: tool name allowlist pattern · args ≤64KB · tenant/purpose validated · idempotency `sha256(tool, canonical args, principal)`.
- **HTTP**: scheme allowlist · metadata/loopback/private-literal deny (DNS-rebinding + redirects need fetch-layer enforcement, P1) · `allowPrivate` threaded explicitly · method allowlist · body ≤64KB · `authorization|cookie|api-key` denied.
- **Postgres**: non-empty `allowed_fields` · `1 ≤ max_rows ≤ 1000` · narrowing + recursive filter + explain proof line.
- **A2A**: attenuation + temporal validity + mandatory tenants per `delegation.md`.

New adapters MUST implement this contract and add corpus cases before claiming support.
