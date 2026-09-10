# Data Classification (normative)

Version: 0.4.0. Labels: `PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED < SECRET` (total order).

## Rules

1. Labels MUST come from the fixed set; unknown labels ⇒ `PolicyError` ⇒ INVALID/DENY (never a generic crash).
2. Propagation is conservative join: output label = max(input labels). Empty input set is a caller bug — session labels always include the request label.
3. Inheritance: derived values carry the max of their sources at every filter depth.
4. Sink rule (I4): data MUST NOT cross to a destination capped below its label unless an explicit capability destination grant lists that destination.
5. Declassification is NEVER silent: see `information-flow.md`. Downgrade requires who/why/what/source/destination/transformation/approval recorded; enforcement of declassification grants is P1 (record-only in v0.4).
6. Override semantics: none — no principal, rule, or adapter may lower a label except through recorded declassification.
