import type { Classification } from './types.js';
import { Errors } from './errors.js';

const ORDER: Classification[] = ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED', 'SECRET'];

export function isClassification(v: unknown): v is Classification {
  return typeof v === 'string' && (ORDER as string[]).includes(v);
}

export function rank(c: Classification): number {
  const i = ORDER.indexOf(c);
  // F10: fail CLOSED with a typed error (caught by evaluate → DENY; engine pre-validates → INVALID).
  if (i < 0) throw Errors.policy(`unknown classification ${String(c)}`);
  return i;
}

/** true if data classification is permitted inside a context capped at max */
export function lte(data: Classification, max: Classification): boolean {
  return rank(data) <= rank(max);
}

export function maxLabel(a: Classification, b: Classification): Classification {
  return rank(a) >= rank(b) ? a : b;
}

/** Output label = max of inputs (conservative propagation). */
export function propagate(labels: Classification[]): Classification {
  if (labels.length === 0) return 'PUBLIC';
  return labels.reduce((m, c) => maxLabel(m, c));
}

/** Sink check: data MUST NOT cross to a destination capped below data label (I4). */
export function sinkAllowed(data: Classification, sinkMax: Classification): boolean {
  return lte(data, sinkMax);
}
