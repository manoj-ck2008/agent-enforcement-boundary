// AST-aware SELECT narrowing. Rejects anything it cannot prove non-expanding.
import { Errors } from './errors.js';

/** Literal tokens that can form tautologies: quoted strings, numbers, TRUE/FALSE/NULL. */
const LIT = String.raw`(?:'[^']*'|"[^"]*"|\bTRUE\b|\bFALSE\b|\bNULL\b|\d+(?:\.\d+)?)`;

function normLit(lit: string): string {
  const t = lit.trim().toUpperCase();
  if ((t.startsWith("'") && t.endsWith("'")) || (t.startsWith('"') && t.endsWith('"'))) {
    return `Q:${t.slice(1, -1)}`;
  }
  return `K:${t}`;
}

/** True when WHERE contains `OR <literal> = <same literal>` (any literal shape). */
export function hasOrTautology(where: string): boolean {
  if (!/\bOR\b/i.test(where)) return false;
  const re = new RegExp(`\\bOR\\b[^;]*?(${LIT})\\s*=\\s*(${LIT})`, 'gi');
  let m: RegExpExecArray | null;
  while ((m = re.exec(where)) !== null) {
    if (normLit(m[1]) === normLit(m[2])) return true;
  }
  return false;
}

export interface ParsedSelect {
  fields: string[] | '*';
  table: string;
  where?: string;
  limit?: number;
}

export function parseSelect(sql: string): ParsedSelect {
  if (sql.length > 8192) throw Errors.transform('refusing: SQL exceeds 8KB bound (DoS guard)');
  const m = /^\s*SELECT\s+(.+?)\s+FROM\s+([a-zA-Z_][a-zA-Z0-9_\.]*)\s*(WHERE\s+(.+?))?\s*(LIMIT\s+(\d+))?\s*;?\s*$/is.exec(sql);
  if (!m) throw Errors.transform(`refusing to transform unparseable SQL (only simple SELECT supported): ${sql.slice(0, 120)}`);
  const rawFields = m[1].trim();
  if (/;|--|\/\*/.test(sql.replace(m[0], '')) || /;/.test(rawFields)) {
    throw Errors.transform('refusing: multiple statements or comments');
  }
  // U2: WHERE is restricted passthrough — reject exfiltration/smuggling constructs.
  // Tenant AND does NOT neutralize UNION/JOIN/subquery exfil, so DENY them outright.
  const upper = sql.toUpperCase();
  const forbidden: [RegExp, string][] = [
    [/\bUNION\b/i, 'UNION'],
    [/\bJOIN\b/i, 'JOIN'],
    [/\(\s*SELECT\b/i, 'sub-SELECT'],
    [/\bINTO\s+(OUTFILE|DUMPFILE)\b/i, 'INTO OUTFILE'],
    [/\bLOAD_FILE\s*\(/i, 'LOAD_FILE()'],
    [/--/, 'inline comment --'],
    [/\/\*/, 'block comment'],
    [/\bpg_sleep\s*\(/i, 'pg_sleep()'],
    [/\bCOPY\s+(TO|FROM)\b/i, 'COPY TO/FROM'],
    [/\bEXEC(UTE)?\b/i, 'EXEC'],
  ];
  for (const [re, label] of forbidden) {
    if (re.test(sql) || re.test(upper)) throw Errors.transform(`refusing: forbidden construct ${label} (fail-closed, I2)`);
  }
  const where = m[4]?.trim() ?? '';
  // F07: reject tautological comparisons after OR — any literal=literal shape
  // (1=1, 'a'='a', 2=2, TRUE=TRUE), not just 1=1. Tenant AND still applies, but
  // tautologies signal exfiltration intent → deny for forensic clarity.
  if (hasOrTautology(where)) {
    throw Errors.transform('refusing: OR-tautology in WHERE (fail-closed)');
  }
  const fields = rawFields === '*' ? '*' : rawFields.split(',').map((f) => f.trim()).filter(Boolean);
  if (fields !== '*' && fields.some((f) => !/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(f))) {
    throw Errors.transform(`refusing: non-simple field expression (possible injection): ${rawFields}`);
  }
  if (m[2].includes('.') && m[2].split('.').some((p) => !/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(p))) {
    throw Errors.transform(`refusing: unsafe table reference: ${m[2]}`);
  }
  return { fields, table: m[2], where: m[4]?.trim(), limit: m[6] ? Number(m[6]) : undefined };
}

export interface NarrowOpts {
  allowed_fields: string[];
  max_rows: number;
  tenant_field?: string;
  tenant_value?: string;
}

/** Non-expanding narrowing (I2): selected fields ⊆ allowed, limit ≤ max, tenant predicate ANDed. */
export function narrowSelect(sql: string, opts: NarrowOpts): { effective_sql: string; removed_fields: string[] } {
  const p = parseSelect(sql);
  const allowed = new Set(opts.allowed_fields);
  let fields: string[];
  let removed: string[] = [];
  if (p.fields === '*') {
    fields = [...opts.allowed_fields];
    removed = ['*'];
  } else {
    removed = (p.fields as string[]).filter((f) => !allowed.has(f));
    fields = (p.fields as string[]).filter((f) => allowed.has(f));
    if (fields.length === 0) throw Errors.transform(`DENY: no allowed fields remain (requested ${(p.fields as string[]).join(',')})`);
  }
  const limit = Math.min(p.limit ?? opts.max_rows, opts.max_rows);
  let where = p.where ?? '';
  if (opts.tenant_field && opts.tenant_value) {
    const pred = `${opts.tenant_field} = '${opts.tenant_value.replace(/'/g, "''")}'`;
    where = where ? `(${where}) AND ${pred}` : pred;
  }
  const effective = `SELECT ${fields.join(', ')} FROM ${p.table}${where ? ` WHERE ${where}` : ''} LIMIT ${limit}`;
  return { effective_sql: effective, removed_fields: removed };
}

/** Response filtering (recursive, fail-closed): the allowlist applies at EVERY object
 * depth, arrays are mapped element-wise. Disallowed keys are stripped wherever they
 * appear (nested object / array-of-objects / metadata leaks). Subtrees deeper than
 * MAX_FILTER_DEPTH are stripped (DoS guard against hostile nesting). Primitives pass.
 * `removed` collects stripped paths (`key` or `parent.child`) for audit. */
const MAX_FILTER_DEPTH = 32;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function filterValue(v: unknown, allowed: Set<string>, removed: Set<string>, path: string, depth: number): unknown {
  if (Array.isArray(v)) {
    return v.map((e) => filterValue(e, allowed, removed, path, depth));
  }
  if (!isPlainObject(v)) return v;
  if (depth >= MAX_FILTER_DEPTH) {
    removed.add(path || '(root)');
    return undefined; // stripped: over-deep subtree MUST NOT cross (fail-closed)
  }
  const o: Record<string, unknown> = {};
  for (const [k, val] of Object.entries(v)) {
    const p = path ? `${path}.${k}` : k;
    if (!allowed.has(k)) {
      removed.add(p);
      continue;
    }
    const fv = filterValue(val, allowed, removed, p, depth + 1);
    if (fv !== undefined) o[k] = fv;
    else removed.add(p);
  }
  return o;
}

export function filterRows(rows: Record<string, unknown>[], allowed_fields: string[]): { filtered: Record<string, unknown>[]; removed: string[] } {
  const allowed = new Set(allowed_fields);
  const removedSet = new Set<string>();
  const filtered = rows.map((r) => {
    if (!isPlainObject(r)) {
      removedSet.add('(non-object-row)');
      return {};
    }
    return filterValue(r, allowed, removedSet, '', 0) as Record<string, unknown>;
  });
  return { filtered, removed: [...removedSet] };
}
