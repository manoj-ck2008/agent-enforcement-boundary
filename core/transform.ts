// AST-gated SQL SELECT narrowing and recursive response filtering.
// Rejects anything it cannot prove non-expanding (fail-closed, I2).
import { Errors } from './errors.js';
import {
  collectExprColumns,
  parseSelectAst,
  parseWhereFragmentHasTautology,
  serializeExpr,
  serializeSelectAst,
  type ExprAst,
  type SelectAst,
  type SelectColumnItemAst,
} from './sql-ast.js';

export { parseSelectAst, serializeSelectAst, type SelectAst };

/** True when a WHERE fragment contains any constant-true or self-comparison tautology. */
export function hasOrTautology(where: string): boolean {
  if (!where || !/\bOR\b/i.test(where)) return false;
  return parseWhereFragmentHasTautology(where);
}

export interface ParsedSelect {
  fields: string[] | '*';
  table: string;
  where?: string;
  orderBy?: string[];
  limit?: number;
  offset?: number;
  ast: SelectAst;
}

export function parseSelect(sql: string): ParsedSelect {
  const ast = parseSelectAst(sql);
  const fields = ast.columns === '*' ? '*' : ast.columns.map((c) => c.column);
  const table = ast.from.schema ? `${ast.from.schema}.${ast.from.table}` : ast.from.table;
  const where = ast.where ? serializeExpr(ast.where) : undefined;
  const orderBy = ast.orderBy.length > 0 ? ast.orderBy.map((o) => `${o.column} ${o.direction}`) : undefined;
  return {
    fields,
    table,
    ...(where !== undefined ? { where } : {}),
    ...(orderBy !== undefined ? { orderBy } : {}),
    ...(ast.limit !== undefined ? { limit: ast.limit } : {}),
    ...(ast.offset !== undefined ? { offset: ast.offset } : {}),
    ast,
  };
}

export interface NarrowOpts {
  allowed_fields: string[];
  allowed_filter_fields?: string[];
  denied_fields?: string[];
  allowed_tables?: string[];
  max_rows: number;
  tenant_field?: string;
  tenant_value?: string;
}

/** Non-expanding AST narrowing (I2): selected fields ⊆ allowed, limit ≤ max, tenant predicate ANDed. */
export function narrowSelect(sql: string, opts: NarrowOpts): { effective_sql: string; removed_fields: string[] } {
  if (!Number.isInteger(opts.max_rows) || opts.max_rows < 1) {
    throw Errors.transform(`refusing: max_rows must be a positive integer, got ${String(opts.max_rows)}`);
  }
  const hasTenantField = opts.tenant_field !== undefined && opts.tenant_field !== '';
  const hasTenantValue = opts.tenant_value !== undefined && opts.tenant_value !== '';
  if (hasTenantField !== hasTenantValue) {
    throw Errors.transform('refusing: tenant_field and tenant_value must both be provided together');
  }
  const ast = parseSelectAst(sql);

  if (opts.allowed_tables !== undefined) {
    const allowedTables = new Set(opts.allowed_tables.map((t) => t.toLowerCase()));
    const rawTable = ast.from.table.toLowerCase();
    const schemaLower = ast.from.schema?.toLowerCase();
    const qualifiedTable = schemaLower ? `${schemaLower}.${rawTable}` : rawTable;
    const permitted = schemaLower
      ? allowedTables.has(qualifiedTable) || (schemaLower === 'public' && allowedTables.has(rawTable))
      : allowedTables.has(rawTable);
    if (!permitted) {
      throw Errors.transform(`refusing: table '${ast.from.schema ? `${ast.from.schema}.${ast.from.table}` : ast.from.table}' not in allowed_tables`);
    }
  }

  const allowedCols = new Set(opts.allowed_fields.map((f) => f.split('.')[0].toLowerCase()));
  const deniedCols = new Set((opts.denied_fields ?? []).map((f) => f.toLowerCase()));

  if (opts.allowed_filter_fields !== undefined || deniedCols.size > 0) {
    const permittedFilter = new Set([
      ...allowedCols,
      ...(opts.allowed_filter_fields ?? []).map((f) => f.toLowerCase()),
      ...(opts.tenant_field ? [opts.tenant_field.toLowerCase()] : []),
    ]);

    if (ast.where) {
      for (const col of collectExprColumns(ast.where)) {
        const lowerCol = col.toLowerCase();
        if (deniedCols.has(lowerCol)) {
          throw Errors.transform(`refusing: WHERE references denied column '${col}' (side-channel guard)`);
        }
        if (opts.allowed_filter_fields !== undefined && !permittedFilter.has(lowerCol)) {
          throw Errors.transform(`refusing: WHERE references unauthorized filter column '${col}' (side-channel guard)`);
        }
      }
    }

    for (const o of ast.orderBy) {
      const lowerCol = o.column.toLowerCase();
      if (deniedCols.has(lowerCol)) {
        throw Errors.transform(`refusing: ORDER BY references denied column '${o.column}' (side-channel guard)`);
      }
      if (opts.allowed_filter_fields !== undefined && !permittedFilter.has(lowerCol)) {
        throw Errors.transform(`refusing: ORDER BY references unauthorized sort column '${o.column}' (side-channel guard)`);
      }
    }
  }

  let keptColumns: SelectColumnItemAst[];
  const removed: string[] = [];

  if (ast.columns === '*') {
    const seenLower = new Set<string>();
    const projectedNames: string[] = [];
    for (const f of opts.allowed_fields) {
      const colName = f.split('.')[0];
      const lower = colName.toLowerCase();
      if (!seenLower.has(lower) && !deniedCols.has(lower)) {
        seenLower.add(lower);
        projectedNames.push(colName);
      }
    }
    if (projectedNames.length === 0) {
      throw Errors.transform('DENY: no allowed fields remain for SELECT *');
    }
    const tableQual = ast.from.alias;
    keptColumns = projectedNames.map((col) => (tableQual ? { table: tableQual, column: col } : { column: col }));
    removed.push('*');
  } else {
    keptColumns = [];
    for (const c of ast.columns) {
      const lower = c.column.toLowerCase();
      if (deniedCols.has(lower) || !allowedCols.has(lower)) {
        removed.push(c.column);
      } else {
        keptColumns.push(c);
      }
    }
    if (keptColumns.length === 0) {
      throw Errors.transform(`DENY: no allowed fields remain (requested ${ast.columns.map((c) => c.column).join(',')})`);
    }
  }

  const limit = Math.min(ast.limit ?? opts.max_rows, opts.max_rows);

  let effectiveWhere: ExprAst | undefined = ast.where;
  if (opts.tenant_field && opts.tenant_value) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(opts.tenant_field)) {
      throw Errors.transform(`refusing: invalid tenant_field '${opts.tenant_field}'`);
    }
    const tenantPredicate: ExprAst = {
      kind: 'cmp',
      op: '=',
      left: ast.from.alias
        ? { kind: 'column', table: ast.from.alias, column: opts.tenant_field }
        : { kind: 'column', column: opts.tenant_field },
      right: { kind: 'literal', valueType: 'string', value: opts.tenant_value },
    };
    effectiveWhere = effectiveWhere
      ? { kind: 'and', left: { kind: 'paren', expr: effectiveWhere }, right: tenantPredicate }
      : tenantPredicate;
  }

  const narrowedAst: SelectAst = {
    distinct: ast.distinct,
    columns: keptColumns,
    from: ast.from,
    where: effectiveWhere,
    orderBy: ast.orderBy,
    limit,
    offset: ast.offset,
  };

  return {
    effective_sql: serializeSelectAst(narrowedAst),
    removed_fields: removed,
  };
}

export interface FilterRowsOpts {
  /** Fields or dot-paths to replace with `mask_value` (`[REDACTED]` by default) instead of omitting. */
  mask_fields?: string[];
  mask_value?: string;
}

const MAX_FILTER_DEPTH = 32;
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

interface CompiledAllowlist {
  maskOnly: boolean;
  hasDotPaths: boolean;
  bareSet: Set<string>;
  exactPaths: Set<string>;
  containerPrefixes: Set<string>;
  wildcardPrefixes: string[];
  maskExact: Set<string>;
  maskBare: Set<string>;
  maskValue: string;
}

function compileAllowlist(allowed_fields: string[], opts?: FilterRowsOpts): CompiledAllowlist {
  const bareSet = new Set<string>();
  const exactPaths = new Set<string>();
  const containerPrefixes = new Set<string>();
  const wildcardPrefixes: string[] = [];
  let hasDotPaths = false;

  for (const raw of allowed_fields) {
    const clean = raw.replace(/\[\]/g, '');
    if (clean.includes('.')) {
      hasDotPaths = true;
      if (clean.endsWith('.*')) {
        const base = clean.slice(0, -2);
        wildcardPrefixes.push(base);
        const parts = base.split('.');
        for (let i = 1; i <= parts.length; i++) {
          containerPrefixes.add(parts.slice(0, i).join('.'));
        }
      } else {
        exactPaths.add(clean);
        const parts = clean.split('.');
        for (let i = 1; i < parts.length; i++) {
          containerPrefixes.add(parts.slice(0, i).join('.'));
        }
      }
    } else {
      bareSet.add(clean);
    }
  }

  const maskExact = new Set<string>();
  const maskBare = new Set<string>();
  for (const m of opts?.mask_fields ?? []) {
    const clean = m.replace(/\[\]/g, '');
    if (clean.includes('.')) maskExact.add(clean);
    else maskBare.add(clean);
  }

  return {
    maskOnly: false,
    hasDotPaths,
    bareSet,
    exactPaths,
    containerPrefixes,
    wildcardPrefixes,
    maskExact,
    maskBare,
    maskValue: opts?.mask_value ?? '[REDACTED]',
  };
}

function containsObjectsDeep(arr: unknown[]): boolean {
  for (const item of arr) {
    if (isPlainObject(item)) return true;
    if (Array.isArray(item) && containsObjectsDeep(item)) return true;
  }
  return false;
}

function isPathAllowed(
  path: string,
  key: string,
  depth: number,
  isContainerValue: boolean,
  cfg: CompiledAllowlist,
): boolean {
  if (!cfg.hasDotPaths) {
    return cfg.bareSet.has(key);
  }
  if (cfg.exactPaths.has(path)) return true;
  if (depth === 0 && cfg.bareSet.has(key)) return true;
  for (const wp of cfg.wildcardPrefixes) {
    if (path === wp || path.startsWith(`${wp}.`)) return true;
  }
  if (isContainerValue && cfg.containerPrefixes.has(path)) return true;
  return false;
}

function isSafeLeaf(v: unknown): boolean {
  return v === null || v === undefined || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean' || v instanceof Date;
}

function filterValue(v: unknown, cfg: CompiledAllowlist, removed: Set<string>, path: string, depth: number): unknown {
  if (depth >= MAX_FILTER_DEPTH) {
    if (Array.isArray(v) || (v !== null && typeof v === 'object' && !isSafeLeaf(v))) {
      removed.add(path || '(root)');
      return undefined;
    }
    return v;
  }
  if (Array.isArray(v)) {
    const outArr: unknown[] = [];
    for (const e of v) {
      const fv = filterValue(e, cfg, removed, path, depth + 1);
      if (fv !== undefined) outArr.push(fv);
    }
    return outArr;
  }
  if (isSafeLeaf(v)) return v;
  if (!isPlainObject(v)) {
    // Strip opaque non-plain objects (Map, Set, class instances) instead of passing them unfiltered.
    removed.add(path || '(non-plain-object)');
    return undefined;
  }

  const out: Record<string, unknown> = {};
  for (const [k, val] of Object.entries(v)) {
    if (FORBIDDEN_PROTO_KEYS.has(k)) {
      removed.add(path ? `${path}.${k}` : k);
      continue;
    }
    const p = path ? `${path}.${k}` : k;
    if (!cfg.maskOnly) {
      const isContainer = isPlainObject(val) || (Array.isArray(val) && containsObjectsDeep(val));
      if (!isPathAllowed(p, k, depth, isContainer, cfg)) {
        removed.add(p);
        continue;
      }
    }

    if (cfg.maskExact.has(p) || cfg.maskBare.has(k)) {
      out[k] = cfg.maskValue;
      continue;
    }

    const fv = filterValue(val, cfg, removed, p, depth + 1);
    if (fv !== undefined) out[k] = fv;
    else removed.add(p);
  }
  return out;
}

export function maskJsonFields(value: unknown, maskFields: string[]): unknown {
  const cfg = compileAllowlist([], { mask_fields: maskFields });
  cfg.maskOnly = true;
  return filterValue(value, cfg, new Set(), '', 0);
}

export function filterRows(
  rows: Record<string, unknown>[],
  allowed_fields: string[],
  opts?: FilterRowsOpts,
): { filtered: Record<string, unknown>[]; removed: string[] } {
  const cfg = compileAllowlist(allowed_fields, opts);
  const removedSet = new Set<string>();
  const filtered = rows.map((r) => {
    if (!isPlainObject(r)) {
      removedSet.add('(non-object-row)');
      return {};
    }
    return filterValue(r, cfg, removedSet, '', 0) as Record<string, unknown>;
  });
  return { filtered, removed: [...removedSet] };
}
