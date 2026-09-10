# SECURITY LIMITATIONS (normative — read before deploying)

## Guaranteed (tested, v0.3)

- Default-deny (I1); forbid-wins; explicit fail-closed on policy-engine error (I8).
- Non-expanding narrowing for `simple-select-v1` (I2): fields ⊆ allowed, limit ≤ max, tenant ANDed; UNION/JOIN/subquery/tautology → DENY.
- Recursive response filtering: allowlist enforced at every object depth, arrays mapped element-wise; nested/array leaks stripped; >32-deep subtrees stripped (DoS guard); stripped paths reported in `removed`.
- Approval binding fail-closed: `REQUIRE_APPROVAL`/`REQUIRE_STEP_UP` never execute implicitly (I5).
- Receipt integrity: Ed25519 over canonical JSON; tamper → INVALID; 24h expiry enforced (I6).
- Attenuation: child fields/classification/max_rows/destinations/purpose/temporal ⊆ parent (I3).
- State integrity: illegal transitions throw; terminal states immutable (I7).
- SSRF: metadata + private-range + creds-in-URL denied; method allowlist; 64KB bounds.
- Config: unknown/invalid `boundary.json` fields fail early with field/problem/expected/correction (`doctor` reports validity).

## Conditionally guaranteed (deployment + config dependent)

- Tenant isolation: holds iff every query passes through narrowing AND native DB ACLs also enforce tenant (defense in depth — boundary alone is insufficient if direct DB access exists).
- Egress: holds iff `sinkMax` + destination allowlists configured AND network policy blocks direct egress.
- Effect idempotency: effectively-once iff same `idempotency_key` reused AND bindings survive restart (snapshot path configured + valid at boot; otherwise VOLATILE — restart breaks the guarantee).
- Delegation: holds iff parent expiry checked AND cross-tenant requires trusted flag AND lineage preserved.

## Not guaranteed

- Error-message/stack-trace content inside backend payloads beyond key-stripping (keys filtered; free-text secrets in string values are NOT scanned).
- `ORDER BY` semantics, aggregates, JOINs, multi-dialect SQL.
- Non-interference / formal IFC proofs.
- Exact-once effects; durability without a snapshot path; automatic reconciliation.
- Cedar/Rego/CEL import; universal adapter coverage.
- Prompt-injection defense in model weights; secrets already in model context.

## Out of scope (adversary wins — use other controls)

Direct API/DB/filesystem/network access bypassing the boundary; compromised runtime host; stolen signing keys; policy-write compromise; side channels (timing/size); host OS/k8s/IAM/secret-manager compromise.
