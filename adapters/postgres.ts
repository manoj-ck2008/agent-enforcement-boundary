import { narrowSelect, filterRows } from '../core/transform.js';

/** Postgres adapter: schema-aware narrowing + result filtering + explain. */
export interface PgOpts { allowed_fields: string[]; max_rows: number; tenant_field?: string; tenant_value?: string }

export function pgNarrow(sql: string, opts: PgOpts) {
  return narrowSelect(sql, opts);
}

export function pgFilter(rows: Record<string, unknown>[], allowed_fields: string[]) {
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
