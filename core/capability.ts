import { createHash } from 'node:crypto';
import type { Capability } from './types.js';
import { Errors } from './errors.js';

export function canonicalize(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v) ?? 'null';
  if (Array.isArray(v)) return `[${v.map(canonicalize).join(',')}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o).sort().map((k) => `${JSON.stringify(k)}:${canonicalize(o[k])}`).join(',')}}`;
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

/** I3: child ⊆ parent on fields, max_rows, classification, destinations, purpose,
 * temporal window, resource, operation, scope, rate. Anything uncompared is a bypass. */
export function isAttenuated(child: Capability, parent: Capability): boolean {
  const cf = new Set(child.constraints?.allowed_fields ?? []);
  const pf = new Set(parent.constraints?.allowed_fields ?? []);
  if (child.constraints?.allowed_fields && parent.constraints?.allowed_fields) {
    for (const f of cf) if (!pf.has(f)) return false;
  } else if (child.constraints?.allowed_fields && !parent.constraints?.allowed_fields) {
    // parent unbounded, child bounded => attenuated
  } else if (!child.constraints?.allowed_fields && parent.constraints?.allowed_fields) {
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
  const r = (c?: string) => order.indexOf(c ?? 'SECRET');
  if (r(child.data_policy?.maximum_classification) > r(parent.data_policy?.maximum_classification)) return false;
  if ((child.constraints?.max_rows ?? Infinity) > (parent.constraints?.max_rows ?? Infinity)) return false;
  const cd = child.egress?.allowed_destinations, pd = parent.egress?.allowed_destinations;
  if (cd && pd) for (const d of cd) if (!pd.includes(d)) return false;
  if (cd && !pd) return false; // parent denies egress, child permits → widening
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
