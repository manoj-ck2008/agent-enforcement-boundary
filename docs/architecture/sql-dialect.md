# SQL Dialect Strategy (normative for v0.2)

## Supported dialect: `simple-select-v1`

```sql
SELECT <field[, field...] | *> FROM <table[.table]> [WHERE <restricted>] [LIMIT n];
```

- `<field>`: `/^[A-Za-z_][A-Za-z0-9_]*$/`. No aliases, functions, casts, `*` qualified, JSON paths.
- `<table>`: dot-separated identifiers, same charset.
- `<restricted WHERE>`: comparison predicates over allowed fields; NO `UNION`, `JOIN`, sub-`SELECT`, `INTO OUTFILE`, `LOAD_FILE()`, comments (`--`, `/*`), `COPY`, `EXEC`, `pg_sleep()`, `OR 1=1` tautologies.
- `LIMIT`: clamped to `min(requested, capability.max_rows)`.
- Tenant predicate `tenant = '<escaped>'` is ANDed; single-quote escaping (`''`) only — no dollar-quoting.

## Transformation guarantees

- `effective.fields ⊆ allowed_fields`; `*` expands to exactly `allowed_fields` (never schema discovery).
- `effective.limit ≤ max_rows`.
- Tenant predicate is never removed; if caller WHERE already constrains tenant to another value, result is `(... ) AND tenant='mine'` (may return zero rows — safe).
- Anything unparseable or containing a forbidden construct → `TRANSFORMATION_ERROR` (fail-closed, I2). Never best-effort.

## Known unsafe patterns (DENY, tested)

`UNION [ALL] SELECT`, `JOIN`, `(SELECT …)`, stacked `;`, `--`/`/*`, `OR '1'='1'`, `LOAD_FILE`, `INTO OUTFILE/DUMPFILE`, `COPY TO/FROM`, `EXEC(UTE)`, `pg_sleep()`.

## Unsupported (explicit, not silent)

CTEs, window functions, aggregates, GROUP BY/HAVING, ORDER BY (dropped — deterministic LIMIT without ORDER is documented as sampling, not ranking), FOR UPDATE, RETURNING, multi-statement, prepared-statement protocol, LISTEN/NOTIFY, advisory locks, extensions (PostGIS, pgvector operators), non-UTF8 identifiers.

Expand only with: parser support + narrowing proof + `tests/hardening` cases + this doc updated + CHANGELOG entry.
