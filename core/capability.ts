import { createHash } from 'node:crypto';
import type { Capability } from './types.js';
import { Errors } from './errors.js';

function canonicalizeInner(v: unknown, seen: Set<object>): string {
  if (v === null || v === undefined) return 'null';
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw Errors.policy(`non-finite number cannot be canonicalized: ${String(v)}`);
    return Object.is(v, -0) ? '0' : JSON.stringify(v);
  }
  if (typeof v === 'bigint') {
    throw Errors.policy('bigint values are not supported in canonical JSON');
  }
  if (typeof v !== 'object') return JSON.stringify(v) ?? 'null';
  if (seen.has(v)) throw Errors.policy('circular reference cannot be canonicalized');
  seen.add(v);
  try {
    if (Array.isArray(v)) return `[${v.map((item) => canonicalizeInner(item, seen)).join(',')}]`;
    const o = v as Record<string, unknown>;
    const entries: string[] = [];
    for (const k of Object.keys(o).sort()) {
      if (o[k] === undefined) continue;
      entries.push(`${JSON.stringify(k)}:${canonicalizeInner(o[k], seen)}`);
    }
    return `{${entries.join(',')}}`;
  } finally {
    seen.delete(v);
  }
}

export function canonicalize(v: unknown): string {
  return canonicalizeInner(v, new Set());
}

export function sha256Hex(s: string): string {
  return createHash('sha256').update(s, 'utf8').digest('hex');
}

export function capabilityHash(c: Capability): string {
  return sha256Hex(canonicalize(c));
}

export function validateCapability(c: Capability): void {
  if (!c.id) throw Errors.capability('capability.id is required');
  if (!c.principal?.id) throw Errors.capability('capability.principal.id is required');
  if (!c.resource?.type) throw Errors.capability('capability.resource.type is required');
  if (!c.operation?.type) throw Errors.capability('capability.operation.type is required');
  if (!c.effects?.type) throw Errors.capability('capability.effects.type is required');
  if (c.constraints?.allowed_fields && new Set(c.constraints.allowed_fields).size !== c.constraints.allowed_fields.length) {
    throw Errors.capability('allowed_fields MUST NOT contain duplicates');
  }
}

function isCaseInsensitiveSubset(child?: string[], parent?: string[]): boolean {
  if (!parent) return true;
  if (!child) return false;
  const pSet = new Set(parent.map((s) => s.toLowerCase()));
  return child.every((s) => pSet.has(s.toLowerCase()));
}

function isCaseInsensitiveSuperset(child?: string[], parent?: string[]): boolean {
  if (!parent || parent.length === 0) return true;
  const cSet = new Set((child ?? []).map((s) => s.toLowerCase()));
  return parent.every((s) => cSet.has(s.toLowerCase()));
}

function isFieldCoveredByParent(childField: string, parentFields: string[]): boolean {
  const cf = childField.replace(/\[\]/g, '').toLowerCase();
  for (const rawParent of parentFields) {
    const pf = rawParent.replace(/\[\]/g, '').toLowerCase();
    if (pf === cf) return true;
    if (pf.endsWith('.*')) {
      const prefix = pf.slice(0, -2);
      if (cf === prefix || cf.startsWith(`${prefix}.`)) return true;
    }
  }
  return false;
}

/** I3: child ⊆ parent on fields, max_rows, classification, destinations, purpose,
 * temporal window, resource, operation, scope, rate. Anything uncompared is a bypass. */
export function isAttenuated(child: Capability, parent: Capability): boolean {
  const cFields = child.constraints?.allowed_fields;
  const pFields = parent.constraints?.allowed_fields;
  if (cFields !== undefined && pFields !== undefined) {
    for (const f of cFields) {
      if (!isFieldCoveredByParent(f, pFields)) return false;
    }
  } else if (cFields === undefined && pFields !== undefined) {
    return false; // child widens to unbounded
  }
  if (!isCaseInsensitiveSubset(child.constraints?.allowed_tables, parent.constraints?.allowed_tables)) {
    return false;
  }
  if (!isCaseInsensitiveSubset(child.constraints?.allowed_filter_fields, parent.constraints?.allowed_filter_fields)) {
    return false;
  }
  if (!isCaseInsensitiveSuperset(child.constraints?.denied_fields, parent.constraints?.denied_fields)) {
    return false;
  }
  if (!isCaseInsensitiveSuperset(child.constraints?.mask_fields, parent.constraints?.mask_fields)) {
    return false;
  }
  const order = ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED', 'SECRET'];
  const cClass = child.data_policy?.maximum_classification ?? 'SECRET';
  const pClass = parent.data_policy?.maximum_classification ?? 'SECRET';
  const cr = order.indexOf(cClass);
  const pr = order.indexOf(pClass);
  if (cr < 0 || pr < 0 || cr > pr) return false;
  if ((child.constraints?.max_rows ?? Infinity) > (parent.constraints?.max_rows ?? Infinity)) return false;
  const cd = child.egress?.allowed_destinations;
  const pd = parent.egress?.allowed_destinations;
  if (cd !== undefined && pd !== undefined) {
    const pDestSet = new Set(pd.map((d) => d.toLowerCase().replace(/\.+$/, '')));
    for (const d of cd) {
      if (!pDestSet.has(d.toLowerCase().replace(/\.+$/, ''))) return false;
    }
  } else if (cd !== undefined && pd === undefined) {
    return false; // parent denies egress, child permits -> widening
  } else if (cd === undefined && pd !== undefined) {
    return false; // child drops parent egress allowlist
  }
  // purpose narrowing: child purpose must equal parent purpose when parent sets one
  if (parent.purpose?.id && child.purpose?.id !== parent.purpose.id) return false;
  // temporal narrowing: child window must sit inside parent window
  if (!isTemporalSubset(child.temporal, parent.temporal)) return false;
  // resource/operation narrowing: no pivots (F02)
  if (child.resource.type !== parent.resource.type) return false;
  if (child.operation.type !== parent.operation.type) return false;
  const cscope = child.resource.scope ?? {};
  for (const [k, v] of Object.entries(parent.resource.scope ?? {})) {
    if (!Object.prototype.hasOwnProperty.call(cscope, k) || cscope[k] !== v) return false;
  }
  // rate narrowing: child allowance must not exceed parent allowance (unbounded parent + bounded child = narrowing, ok)
  const crate = child.rate?.max_per_minute ?? null, prate = parent.rate?.max_per_minute ?? null;
  if ((crate ?? Infinity) > (prate ?? Infinity)) return false;
  return true;
}

/** Returns null when unset/empty, NaN when non-empty and unparseable, or epoch ms. */
function parseTemporalBound(v?: string | null): number | null {
  if (v === undefined || v === null || v === '') return null;
  const t = Date.parse(v);
  return Number.isNaN(t) ? NaN : t;
}

export function isTemporalSubset(
  child?: { not_before?: string | null; not_after?: string | null },
  parent?: { not_before?: string | null; not_after?: string | null },
): boolean {
  const cb = parseTemporalBound(child?.not_before);
  const ca = parseTemporalBound(child?.not_after);
  const pb = parseTemporalBound(parent?.not_before);
  const pa = parseTemporalBound(parent?.not_after);
  if (Number.isNaN(cb) || Number.isNaN(ca) || Number.isNaN(pb) || Number.isNaN(pa)) return false;
  if (pb !== null && (cb === null || cb < pb)) return false;
  if (pa !== null && (ca === null || ca > pa)) return false;
  if (cb !== null && ca !== null && cb > ca) return false;
  return true;
}

/** Temporal validity: now must sit inside capability window. */
export function isTemporallyValid(c: Capability, now = Date.now()): boolean {
  const b = parseTemporalBound(c.temporal?.not_before);
  const a = parseTemporalBound(c.temporal?.not_after);
  if (Number.isNaN(b) || Number.isNaN(a)) return false;
  if (b !== null && now < b) return false;
  if (a !== null && now > a) return false;
  return true;
}
