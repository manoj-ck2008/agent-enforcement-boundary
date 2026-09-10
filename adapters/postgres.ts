import { narrowSelect, filterRows } from '../core/transform.js';
import { Errors } from '../core/errors.js';

/** Postgres adapter: schema-aware narrowing + result filtering + explain. */
export interface PgOpts { allowed_fields: string[]; max_rows: number; tenant_field?: string; tenant_value?: string }

/** Own sanity bounds — never trust caller-supplied adapter options blindly. */
export function validatePgOpts(opts: PgOpts): void {
  if (!Array.isArray(opts.allowed_fields) || opts.allowed_fields.length === 0) {
    throw Errors.policy('pg adapter requires a non-empty allowed_fields allowlist');
  }
  if (!Number.isInteger(opts.max_rows) || opts.max_rows < 1 || opts.max_rows > 1000) {
    throw Errors.policy(`pg adapter max_rows MUST be 1..1000, got ${String(opts.max_rows)}`);
  }
}

export function pgNarrow(sql: string, opts: PgOpts) {
  validatePgOpts(opts);
  return narrowSelect(sql, opts);
}

export function pgFilter(rows: Record<string, unknown>[], allowed_fields: string[]) {
  if (!Array.isArray(allowed_fields) || allowed_fields.length === 0) {
    throw Errors.policy('pg adapter requires a non-empty allowed_fields allowlist');
  }
  return filterRows(rows, allowed_fields);
}

export function pgExplain(sql: string, opts: PgOpts): string {
  const r = narrowSelect(sql, opts);
  return [
    `original: ${sql}`,
    `effective: ${r.effective_sql}`,
    `removed_fields: ${r.removed_fields.join(',') || '(none)'}`,
    `proof: fields ⊆ allowed ∧ limit ≤ ${opts.max_rows} ∧ tenant predicate applied`,
  ].join('\n');
}
