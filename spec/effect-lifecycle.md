# Effect Lifecycle (normative)

Version: 0.3.0. `authorize → reserve → execute → verify → commit`; idempotency required; never claim exact-once without proof.

## Stages

`AUTHORIZED → RESERVED (reservation_id) → EXECUTED (provider_correlation) → VERIFIED → COMMITTED (commit_id)`, with `FAILED` on verification failure. Each transition validates its precondition and throws `EffectError` otherwise. Re-authorizing an existing `idempotency_key` binds the SAME effect record (effectively-once), never a duplicate.

## Guarantees (exact language)

- effectively-once per `idempotency_key` WITHIN a ledger lifetime. No exact-once claim: the provider, not the boundary, owns the external fact.
- `at-most-once` reservation: `reserve` requires `AUTHORIZED`; double-reserve throws.
- No silent commit: `commit` requires `VERIFIED`; uncertain outcomes MUST surface as `FAILED` + operator recovery (→ `RECOVERY_REQUIRED`), never as `COMMITTED`.

## Restart recovery (v0.3 snapshot)

- `saveLedgerToFile` / `loadLedgerFromFile`: atomic (tmp + rename) JSON snapshot of bindings (`snapshot_version=1`), 1MB bound, schema-validated. Corrupt/oversize/unknown-version snapshots fail CLOSED at boot — never silently start empty.
- Engine opt `effectSnapshotPath`: hydrates on construction; re-snapshots after every write-effect commit. Snapshot-write failure is post-commit (the provider call already happened), so it logs `effect-snapshot-failed` and continues; the operator reconciles via receipts. Without a snapshot path the ledger is VOLATILE across restarts.
- `listUncommitted()`: non-COMMITTED bindings are operator reconciliation candidates (mid-flight records reload as-is for triage to `RECOVERY_REQUIRED`).

Production side effects REQUIRE a snapshot path (or a future durable store behind `DurableEffectStore`) + the `RECOVERY_REQUIRED` runbook. See `docs/security/DEPLOYMENT_ASSURANCE.md`.
