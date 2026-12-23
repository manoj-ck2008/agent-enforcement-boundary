import { narrowSelect, filterRows } from '../core/transform.js';
import { Errors } from '../core/errors.js';
import type { ApprovalToken } from '../core/approval.js';
import type { Classification } from '../core/types.js';
import type { Boundary, GuardQueryResult } from '../sdk/typescript/src/guard.js';

/** Postgres adapter: schema-aware narrowing, result filtering, explain, and structural pg.Pool guard. */
export interface PgOpts {
  allowed_fields: string[];
  allowed_filter_fields?: string[];
  denied_fields?: string[];
  allowed_tables?: string[];
  max_rows: number;
  tenant_field?: string;
  tenant_value?: string;
}

export interface PgQueryConfig {
  text: string;
  values?: unknown[];
  name?: string;
  rowMode?: string;
}

export interface SqlQueryable<TRow = Record<string, unknown>> {
  query(textOrConfig: string | PgQueryConfig, values?: unknown[]): Promise<{ rows: TRow[]; rowCount?: number | null }>;
}

export interface PgGuardContext {
  principal: string;
  tenant?: string;
  purpose?: string;
  operation?: string;
  resource?: string;
  classification?: Classification;
  destination?: string;
  idempotency_key?: string;
  approval_token?: ApprovalToken;
}

/** Own sanity bounds: never trust caller-supplied adapter options blindly. */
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
  validatePgOpts(opts);
  const r = narrowSelect(sql, opts);
  const tenantNote = opts.tenant_field && opts.tenant_value
    ? `tenant predicate applied (${opts.tenant_field})`
    : 'tenant predicate omitted';
  return [
    `original: ${sql}`,
    `effective: ${r.effective_sql}`,
    `removed_fields: ${r.removed_fields.join(',') || '(none)'}`,
    `proof: fields <= allowed AND limit <= ${opts.max_rows} AND ${tenantNote}`,
  ].join('\n');
}

/**
 * Wrap any node-postgres (`pg.Pool` / `pg.Client`) or compatible `SqlQueryable`
 * so every `.query(sql, values)` or `.query({ text, values })` call is AST-narrowed,
 * tenant-scoped, row-filtered, and receipt-signed before returning rows.
 */
export function guardPgPool(
  pool: SqlQueryable,
  boundary: Boundary,
  defaultContext: PgGuardContext,
): {
  query<TRow extends Record<string, unknown> = Record<string, unknown>>(
    sqlOrConfig: string | PgQueryConfig,
    valuesOrContext?: unknown[] | Partial<PgGuardContext>,
    overrideContext?: Partial<PgGuardContext>,
  ): Promise<GuardQueryResult & { rows: TRow[]; rowCount: number }>;
} {
  return {
    async query<TRow extends Record<string, unknown> = Record<string, unknown>>(
      sqlOrConfig: string | PgQueryConfig,
      valuesOrContext?: unknown[] | Partial<PgGuardContext>,
      overrideContext?: Partial<PgGuardContext>,
    ): Promise<GuardQueryResult & { rows: TRow[]; rowCount: number }> {
      let sql: string;
      let values: unknown[] | undefined;
      let configObj: PgQueryConfig | undefined;
      let ctxOverride: Partial<PgGuardContext> | undefined = overrideContext;

      if (typeof sqlOrConfig === 'string') {
        sql = sqlOrConfig;
        values = Array.isArray(valuesOrContext) ? valuesOrContext : undefined;
      } else if (sqlOrConfig !== null && typeof sqlOrConfig === 'object' && typeof sqlOrConfig.text === 'string') {
        configObj = sqlOrConfig;
        sql = sqlOrConfig.text;
        values = Array.isArray(sqlOrConfig.values)
          ? sqlOrConfig.values
          : (Array.isArray(valuesOrContext) ? valuesOrContext : undefined);
        if (!Array.isArray(valuesOrContext) && valuesOrContext && typeof valuesOrContext === 'object' && !overrideContext) {
          ctxOverride = valuesOrContext;
        }
      } else {
        throw Errors.policy('pg adapter query requires a SQL string or { text, values? } config object');
      }

      const ctx = { ...defaultContext, ...ctxOverride };
      const res = await boundary.guardQuery(
        {
          principal: ctx.principal,
          tenant: ctx.tenant,
          purpose: ctx.purpose,
          operation: ctx.operation ?? 'db.query',
          resource: ctx.resource ?? 'database',
          sql,
          args: values && values.length > 0 ? { values } : undefined,
          classification: ctx.classification,
          destination: ctx.destination,
          idempotency_key: ctx.idempotency_key,
          approval_token: ctx.approval_token,
        },
        async (effectiveSql) => {
          const dbRes = configObj
            ? await pool.query({ ...configObj, text: effectiveSql, ...(values !== undefined ? { values } : {}) })
            : await pool.query(effectiveSql, values);
          return (dbRes.rows ?? []) as Record<string, unknown>[];
        },
      );
      return {
        ...res,
        rows: res.rows as TRow[],
        rowCount: res.rows.length,
      };
    },
  };
}
