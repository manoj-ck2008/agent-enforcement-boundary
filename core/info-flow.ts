import type { Classification } from './types.js';
import { propagate } from './classification.js';
import { Errors } from './errors.js';

export interface Declassification {
  who: string;
  why: string;
  what: string;
  source: Classification;
  destination: Classification;
  transformation: string;
  approval: string;
  expiration?: string;
}

/** Session taint tracker: source → session → derived → sink, with explicit declassification. */
export class FlowSession {
  readonly id: string;
  private taint = new Set<Classification>();
  readonly lineage: string[] = [];
  readonly declassifications: Declassification[] = [];

  constructor(id: string) {
    this.id = id;
  }

  ingest(label: Classification, source: string): void {
    this.taint.add(label);
    this.lineage.push(`ingest:${source}:${label}`);
  }

  derive(label: Classification, op: string): void {
    this.taint.add(label);
    this.lineage.push(`derive:${op}:${label}`);
  }

  /**
   * Explicit declassification (never silent). Requires who/why/what/source/dest/
   * transformation/approval; destination MUST NOT exceed policy maximum.
   */
  declassify(d: Declassification): void {
    for (const k of ['who', 'why', 'what', 'source', 'destination', 'transformation', 'approval'] as const) {
      if (!d[k]) throw Errors.dataPolicy(`declassification requires ${k}`);
    }
    this.declassifications.push(d);
    this.lineage.push(`declassify:${d.source}->${d.destination}:${d.why}`);
    // Model: declassification records intent; taint is NOT silently dropped.
    // Enforcement point (engine egress) must evaluate declassification + approval explicitly.
  }

  current(): Classification {
    return propagate([...this.taint]);
  }

  graph(): { nodes: string[]; edges: string[] } {
    return { nodes: [...this.taint], edges: [...this.lineage] };
  }
}
