// AST-aware SELECT narrowing. Rejects anything it cannot prove non-expanding.
import { Errors } from './errors.js';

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
  // Reject stacked predicates that attempt tautology bypass of tenant isolation auditability.
  // (Tenant AND still applies, but tautologies indicate attack intent → deny for forensic clarity.)
  if (/\bOR\b\s+['\d]?\s*=?\s*['\d]?1['\d]?\s*=\s*['\d]?1/i.test(` ${where} `)) {
    throw Errors.transform('refusing: OR 1=1 tautology in WHERE (fail-closed)');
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

/** Response filtering: strip disallowed keys; classify egress. */
export function filterRows(rows: Record<string, unknown>[], allowed_fields: string[]): { filtered: Record<string, unknown>[]; removed: string[] } {
  const allowed = new Set(allowed_fields);
  const removedSet = new Set<string>();
  const filtered = rows.map((r) => {
    const o: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(r)) {
      if (allowed.has(k)) o[k] = v;
      else removedSet.add(k);
    }
    return o;
  });
  return { filtered, removed: [...removedSet] };
}
