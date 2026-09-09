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

/** I3: child ⊆ parent on fields, max_rows, classification, destinations. */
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
  const order = ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED', 'SECRET'];
  const r = (c?: string) => order.indexOf(c ?? 'SECRET');
  if (r(child.data_policy?.maximum_classification) > r(parent.data_policy?.maximum_classification)) return false;
  if ((child.constraints?.max_rows ?? Infinity) > (parent.constraints?.max_rows ?? Infinity)) return false;
  const cd = child.egress?.allowed_destinations, pd = parent.egress?.allowed_destinations;
  if (cd && pd) for (const d of cd) if (!pd.includes(d)) return false;
  if (cd && !pd) return false; // parent denies egress, child permits → widening
  // purpose narrowing: child purpose must equal parent purpose (or parent unset)
  if (child.purpose?.id && parent.purpose?.id && child.purpose.id !== parent.purpose.id) return false;
  // temporal narrowing: child window must sit inside parent window
  if (!isTemporalSubset(child.temporal, parent.temporal)) return false;
  return true;
}

function ts(v?: string | null): number | null {
  if (!v) return null;
  const t = Date.parse(v);
  return Number.isNaN(t) ? null : t;
}

export function isTemporalSubset(
  child?: { not_before?: string | null; not_after?: string | null },
  parent?: { not_before?: string | null; not_after?: string | null },
): boolean {
  if (!child || (!child.not_before && !child.not_after)) return true; // no constraint ⊆ anything
  const cb = ts(child.not_before), ca = ts(child.not_after);
  const pb = ts(parent?.not_before), pa = ts(parent?.not_after);
  if (cb !== null && pb !== null && cb < pb) return false;
  if (ca !== null && pa !== null && ca > pa) return false;
  if ((cb !== null || ca !== null) && !parent) return true; // parent unbounded → child bounded ok
  return true;
}

/** Temporal validity: now must sit inside capability window. */
export function isTemporallyValid(c: Capability, now = Date.now()): boolean {
  const b = ts(c.temporal?.not_before), a = ts(c.temporal?.not_after);
  if (b !== null && now < b) return false;
  if (a !== null && now > a) return false;
  return true;
}
