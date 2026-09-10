# Transformation (normative)

Version: 0.3.0. Parser-gated `simple-select-v1` only; unsafe MUST DENY with original/normalized/effective+reason (never best-effort).

## Grammar

`SELECT <fields|*> FROM <table> [WHERE <restricted>] [LIMIT n]`

## Rules (I2)

1. `effective.fields ⊆ allowed_fields`. `*` → exactly `allowed_fields`. Empty remainder → `TRANSFORMATION_ERROR` (DENY).
2. `effective.limit = min(requested, capability.max_rows)`.
3. Tenant predicate `tenant='<v>'` ANDed (escaped `''`). Never removed.
4. Forbidden → DENY: `UNION`, `JOIN`, sub-`SELECT`, `INTO OUTFILE/DUMPFILE`, `LOAD_FILE()`, comments, `COPY TO/FROM`, `EXEC(UTE)`, `pg_sleep()`, `OR 1=1` tautologies, multi-statement `;`, non-simple field exprs, 8KB+ inputs.
5. Every transformation records `{original, normalized, effective, policy_reason, validation}` (engine `reason` + `pgExplain` proof line).

## Response filtering (recursive, v0.3)

1. The `allowed_fields` allowlist applies at EVERY object depth; arrays are mapped element-wise; primitives pass through.
2. Disallowed keys are stripped wherever they appear (nested objects, arrays-of-objects, metadata envelopes). `removed` reports stripped paths (`key`, `parent.child`) for audit.
3. Subtrees deeper than 32 levels are stripped (DoS guard against hostile nesting) — fail-closed, never passed through.
4. Non-object rows are replaced with `{}` and reported as `(non-object-row)`.

See `docs/architecture/sql-dialect.md` for supported/unsupported/unsafe lists.
