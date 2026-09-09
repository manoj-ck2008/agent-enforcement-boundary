import { randomUUID } from 'node:crypto';
import { Errors } from './errors.js';

export type EffectStage = 'AUTHORIZED' | 'RESERVED' | 'EXECUTED' | 'VERIFIED' | 'COMMITTED' | 'FAILED';

export interface EffectRecord {
  authorization_id: string;
  effect_id: string;
  idempotency_key: string;
  reservation_id?: string;
  commit_id?: string;
  provider_correlation?: string;
  stage: EffectStage;
}

/** Effect lifecycle with idempotency: authorize → reserve → execute → verify → commit. */
export class EffectLedger {
  private byIdempotency = new Map<string, EffectRecord>();

  /**
   * Durability note (ADR-0005): v0.2 ledger is VOLATILE (in-memory). Restart loses
   * idempotency bindings → implement `DurableEffectStore` (file/SQLite/PG) before
   * production side effects. Uncertain states MUST transition to RECOVERY_REQUIRED,
   * never silently to COMMITTED.
   */

  authorize(idempotency_key: string): EffectRecord {
    const existing = this.byIdempotency.get(idempotency_key);
    if (existing) return existing; // effectively-once: replay binds to same effect
    const rec: EffectRecord = {
      authorization_id: randomUUID(),
      effect_id: randomUUID(),
      idempotency_key,
      stage: 'AUTHORIZED',
    };
    this.byIdempotency.set(idempotency_key, rec);
    return rec;
  }

  reserve(rec: EffectRecord): EffectRecord {
    if (rec.stage !== 'AUTHORIZED') throw Errors.effect(`reserve requires AUTHORIZED, got ${rec.stage}`);
    rec.reservation_id = randomUUID();
    rec.stage = 'RESERVED';
    return rec;
  }

  executed(rec: EffectRecord, provider_correlation?: string): EffectRecord {
    if (rec.stage !== 'RESERVED') throw Errors.effect(`execute requires RESERVED, got ${rec.stage}`);
    rec.provider_correlation = provider_correlation ?? randomUUID();
    rec.stage = 'EXECUTED';
    return rec;
  }

  verify(rec: EffectRecord, ok: boolean): EffectRecord {
    if (rec.stage !== 'EXECUTED') throw Errors.effect(`verify requires EXECUTED, got ${rec.stage}`);
    rec.stage = ok ? 'VERIFIED' : 'FAILED';
    if (!ok) throw Errors.effect('provider verification failed; effect NOT committed');
    return rec;
  }

  commit(rec: EffectRecord): EffectRecord {
    if (rec.stage !== 'VERIFIED') throw Errors.effect(`commit requires VERIFIED, got ${rec.stage}`);
    rec.commit_id = randomUUID();
    rec.stage = 'COMMITTED';
    return rec;
  }

  /** Mark uncertain provider outcome for operator recovery (→ RECOVERY_REQUIRED). */
  markUncertain(rec: EffectRecord, reason: string): EffectRecord {
    if (rec.stage === 'COMMITTED') throw Errors.effect('cannot mark COMMITTED as uncertain');
    rec.stage = 'FAILED';
    (rec as EffectRecord & { recovery_reason?: string }).recovery_reason = reason;
    return rec;
  }

  size(): number {
    return this.byIdempotency.size;
  }
}

/** Durable store contract for production ledgers (file/SQLite/PG implementors). */
export interface DurableEffectStore {
  load(idempotency_key: string): Promise<EffectRecord | null>;
  save(rec: EffectRecord): Promise<void>;
}
