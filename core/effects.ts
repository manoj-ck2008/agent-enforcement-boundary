import { randomUUID } from 'node:crypto';
import { readFileSync, writeFileSync, renameSync } from 'node:fs';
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
   * Durability (v0.3): in-memory ledger + opt-in atomic file snapshot
   * (`saveLedgerToFile` / `loadLedgerFromFile`). A snapshot closes the restart
   * window for COMMITTED bindings; records caught mid-flight (AUTHORIZED…VERIFIED)
   * reload as-is so the operator can reconcile them to RECOVERY_REQUIRED.
   * Without a snapshot path the ledger is VOLATILE — never claim durability.
   * Uncertain states MUST transition to RECOVERY_REQUIRED, never silently COMMITTED.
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

  /** Validated export for snapshots (schema-checked on import). */
  exportRecords(): EffectRecord[] {
    return [...this.byIdempotency.values()].map((r) => ({ ...r }));
  }

  importRecords(records: unknown): void {
    if (!Array.isArray(records)) throw Errors.effect('ledger snapshot MUST be an array');
    if (records.length > 100_000) throw Errors.effect('ledger snapshot exceeds 100k records bound');
    const stages: EffectStage[] = ['AUTHORIZED', 'RESERVED', 'EXECUTED', 'VERIFIED', 'COMMITTED', 'FAILED'];
    for (const r of records) {
      if (r === null || typeof r !== 'object') throw Errors.effect('ledger record MUST be an object');
      const rec = r as Record<string, unknown>;
      for (const k of ['authorization_id', 'effect_id', 'idempotency_key', 'stage'] as const) {
        if (typeof rec[k] !== 'string' || (rec[k] as string).length === 0) {
          throw Errors.effect(`ledger record field ${k} is required`);
        }
      }
      if (!stages.includes(rec.stage as EffectStage)) throw Errors.effect(`ledger record stage invalid: ${String(rec.stage)}`);
      this.byIdempotency.set(rec.idempotency_key as string, {
        authorization_id: rec.authorization_id as string,
        effect_id: rec.effect_id as string,
        idempotency_key: rec.idempotency_key as string,
        ...(typeof rec.reservation_id === 'string' ? { reservation_id: rec.reservation_id } : {}),
        ...(typeof rec.commit_id === 'string' ? { commit_id: rec.commit_id } : {}),
        ...(typeof rec.provider_correlation === 'string' ? { provider_correlation: rec.provider_correlation } : {}),
        stage: rec.stage as EffectStage,
      });
    }
  }

  /** Non-COMMITTED bindings: operator reconciliation candidates (→ RECOVERY_REQUIRED). */
  listUncommitted(): EffectRecord[] {
    return [...this.byIdempotency.values()].filter((r) => r.stage !== 'COMMITTED').map((r) => ({ ...r }));
  }
}

const SNAPSHOT_MAX_BYTES = 1024 * 1024; // 1MB bound: snapshots are bindings, not payloads

/** Atomic snapshot write (tmp + rename). Corrupt/oversize input fails CLOSED. */
export function saveLedgerToFile(ledger: EffectLedger, path: string): void {
  const payload = JSON.stringify({ snapshot_version: 1, records: ledger.exportRecords() });
  if (Buffer.byteLength(payload, 'utf8') > SNAPSHOT_MAX_BYTES) {
    throw Errors.effect('ledger snapshot exceeds 1MB bound (investigate binding explosion)');
  }
  const tmp = `${path}.tmp`;
  writeFileSync(tmp, payload, 'utf8');
  renameSync(tmp, path);
}

/** Load + schema-validate. Missing file → caller decides (engine treats as fresh). */
export function loadLedgerFromFile(path: string): EffectLedger {
  let raw: string;
  try {
    raw = readFileSync(path, 'utf8');
  } catch {
    throw Errors.effect(`ledger snapshot unreadable: ${path}`);
  }
  if (Buffer.byteLength(raw, 'utf8') > SNAPSHOT_MAX_BYTES) throw Errors.effect('ledger snapshot exceeds 1MB bound');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw Errors.effect('ledger snapshot is not valid JSON (refusing to boot from corrupt bindings)');
  }
  if (parsed === null || typeof parsed !== 'object' || (parsed as Record<string, unknown>).snapshot_version !== 1) {
    throw Errors.effect('ledger snapshot version unsupported (expected snapshot_version=1)');
  }
  const ledger = new EffectLedger();
  ledger.importRecords((parsed as { records: unknown }).records);
  return ledger;
}

/** Durable store contract for production ledgers (file/SQLite/PG implementors). */
export interface DurableEffectStore {
  load(idempotency_key: string): Promise<EffectRecord | null>;
  save(rec: EffectRecord): Promise<void>;
}
