# Receipt Format (normative)

Version: 1

- Canonical serialization: JCS-like (sorted keys, UTF-8, no whitespace). Hash: SHA-256.
- Signing: Ed25519 (Node `crypto`, Python `cryptography`/`nacl` where available). Key rotation via `kid`.
- Receipt MUST bind: `receipt_version, action_id, principal, capability, resource, operation, policy_hash, input_hash, effective_request_hash, output_hash, decision, effect_status, timestamp, runtime_identity`.
- Verification MUST recompute hashes and verify Ed25519 signature. Forged/tampered receipts MUST fail.
- Replay protection: `(action_id, effect_id, idempotency_key)` unique; verifiers MUST reject duplicates with divergent payloads.
- `RECEIPTED` requires valid signature; signer outage MUST default to `DENY` for high-assurance effects (configurable only for `READ` with explicit policy).

Example in `spec/receipt-example.json` and runtime `receipts/` module.
