import type { Classification } from './types.js';
import { propagate } from './classification.js';

/** Minimal session taint tracker: source → session → derived → sink. */
export class FlowSession {
  readonly id: string;
  private taint = new Set<Classification>();
  readonly lineage: string[] = [];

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

  current(): Classification {
    return propagate([...this.taint]);
  }
}
