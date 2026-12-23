import { randomUUID } from 'node:crypto';
import { readFileSync, writeFileSync, renameSync } from 'node:fs';
import { Errors } from './errors.js';
import type { BoundaryStore } from './store.js';

export type EffectStage = 'AUTHORIZED' | 'RESERVED' | 'EXECUTED' | 'VERIFIED' | 'COMMITTED' | 'FAILED';

export interface CachedEffectOutput {
  filtered_rows: Record<string, unknown>[];
  removed_response_fields?: string[];
  raw?: unknown;
}

export interface EffectRecord {
  authorization_id: string;
  effect_id: string;
  idempotency_key: string;
  request_fingerprint?: string;
  reservation_id?: string;
  commit_id?: string;
  provider_correlation?: string;
  cached_output?: CachedEffectOutput;
  cached_output_omitted?: boolean;
  created_at?: string;
  expires_at?: string;
  stage: EffectStage;
  recovery_reason?: string;
}

export interface EffectLedgerOpts {
  maxEntries?: number;
  ttlMs?: number;
  store?: BoundaryStore;
}

const DEFAULT_MAX_ENTRIES = 10_000;
const DEFAULT_TTL_MS = 24 * 3600_000;
const MAX_CACHED_OUTPUT_BYTES = 64 * 1024;
const SNAPSHOT_MAX_BYTES = 4 * 1024 * 1024;

/** Pre-execution effect lifecycle with idempotency, payload-fingerprint binding, and TTL/LRU bounds. */
export class EffectLedger {
  private byIdempotency = new Map<string, EffectRecord>();
  private readonly maxEntries: number;
  private readonly ttlMs: number;
  private readonly store?: BoundaryStore;

  constructor(opts?: EffectLedgerOpts) {
    this.maxEntries = opts?.maxEntries ?? DEFAULT_MAX_ENTRIES;
    this.ttlMs = opts?.ttlMs ?? DEFAULT_TTL_MS;
    this.store = opts?.store;
    if (this.store) {
      for (const rec of this.store.listEffects()) {
        this.byIdempotency.set(rec.idempotency_key, rec);
      }
    }
  }

  private pruneExpired(now = Date.now()): void {
    for (const [key, rec] of this.byIdempotency) {
      if (rec.stage === 'COMMITTED' && rec.expires_at) {
        const exp = Date.parse(rec.expires_at);
        if (!Number.isNaN(exp) && now > exp) {
          this.byIdempotency.delete(key);
        }
      }
    }
  }

  private evictIfFull(): void {
    if (this.byIdempotency.size < this.maxEntries) return;
    this.pruneExpired();
    while (this.byIdempotency.size >= this.maxEntries) {
      let evicted = false;
      for (const [key, rec] of this.byIdempotency) {
        if (rec.stage === 'COMMITTED' || rec.stage === 'FAILED') {
          this.byIdempotency.delete(key);
          evicted = true;
          break;
        }
      }
      if (!evicted) {
        throw Errors.effect('effect ledger capacity exhausted by uncommitted in-flight records');
      }
    }
  }

  authorize(idempotency_key: string, request_fingerprint?: string): EffectRecord {
    this.pruneExpired();
    let existing = this.byIdempotency.get(idempotency_key);
    if (!existing && this.store) {
      const fromStore = this.store.getEffect(idempotency_key);
      if (fromStore) {
        const exp = fromStore.expires_at ? Date.parse(fromStore.expires_at) : Number.NaN;
        if (!(fromStore.stage === 'COMMITTED' && !Number.isNaN(exp) && Date.now() > exp)) {
          existing = { ...fromStore };
          this.byIdempotency.set(idempotency_key, existing);
        }
      }
    } else if (existing && this.store) {
      const fromStore = this.store.getEffect(idempotency_key);
      if (fromStore) {
        existing = { ...fromStore };
        this.byIdempotency.set(idempotency_key, existing);
      }
    }
    if (existing) {
      if (
        request_fingerprint &&
        existing.request_fingerprint &&
        request_fingerprint !== existing.request_fingerprint
      ) {
        throw Errors.effect(`idempotency_key '${idempotency_key}' conflict: request payload mismatch`);
      }
      // Refresh LRU position for committed entries
      this.byIdempotency.delete(idempotency_key);
      this.byIdempotency.set(idempotency_key, existing);
      return existing;
    }

    this.evictIfFull();
    const now = Date.now();
    const rec: EffectRecord = {
      authorization_id: randomUUID(),
      effect_id: randomUUID(),
      idempotency_key,
      ...(request_fingerprint ? { request_fingerprint } : {}),
      created_at: new Date(now).toISOString(),
      expires_at: new Date(now + this.ttlMs).toISOString(),
      stage: 'AUTHORIZED',
    };
    this.byIdempotency.set(idempotency_key, rec);
    this.store?.putEffect(rec);
    return rec;
  }

  reserve(rec: EffectRecord): EffectRecord {
    if (rec.stage !== 'AUTHORIZED') throw Errors.effect(`reserve requires AUTHORIZED, got ${rec.stage}`);
    rec.reservation_id = randomUUID();
    rec.stage = 'RESERVED';
    this.store?.putEffect(rec);
    return rec;
  }

  executed(rec: EffectRecord, provider_correlation?: string): EffectRecord {
    if (rec.stage !== 'RESERVED') throw Errors.effect(`execute requires RESERVED, got ${rec.stage}`);
    rec.provider_correlation = provider_correlation ?? randomUUID();
    rec.stage = 'EXECUTED';
    this.store?.putEffect(rec);
    return rec;
  }

  verify(rec: EffectRecord, ok: boolean): EffectRecord {
    if (rec.stage !== 'EXECUTED') throw Errors.effect(`verify requires EXECUTED, got ${rec.stage}`);
    rec.stage = ok ? 'VERIFIED' : 'FAILED';
    if (!ok) {
      this.store?.putEffect(rec);
      throw Errors.effect('provider verification failed; effect NOT committed');
    }
    this.store?.putEffect(rec);
    return rec;
  }

  commit(rec: EffectRecord, cached_output?: CachedEffectOutput): EffectRecord {
    if (rec.stage !== 'VERIFIED') throw Errors.effect(`commit requires VERIFIED, got ${rec.stage}`);
    rec.commit_id = randomUUID();
    rec.stage = 'COMMITTED';
    if (cached_output) {
      try {
        const serialized = JSON.stringify(cached_output);
        if (Buffer.byteLength(serialized, 'utf8') <= MAX_CACHED_OUTPUT_BYTES) {
          rec.cached_output = cached_output;
          rec.cached_output_omitted = false;
        } else {
          rec.cached_output_omitted = true;
        }
      } catch {
        // Non-serializable raw output is intentionally omitted from replay cache
        rec.cached_output_omitted = true;
      }
    }
    this.store?.putEffect(rec);
    return rec;
  }

  /** Mark uncertain provider outcome for operator recovery (-> RECOVERY_REQUIRED). */
  markUncertain(rec: EffectRecord, reason: string): EffectRecord {
    if (rec.stage === 'COMMITTED') throw Errors.effect('cannot mark COMMITTED as uncertain');
    rec.stage = 'FAILED';
    rec.recovery_reason = reason;
    this.store?.putEffect(rec);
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
        ...(typeof rec.request_fingerprint === 'string' ? { request_fingerprint: rec.request_fingerprint } : {}),
        ...(typeof rec.reservation_id === 'string' ? { reservation_id: rec.reservation_id } : {}),
        ...(typeof rec.commit_id === 'string' ? { commit_id: rec.commit_id } : {}),
        ...(typeof rec.provider_correlation === 'string' ? { provider_correlation: rec.provider_correlation } : {}),
        ...(rec.cached_output && typeof rec.cached_output === 'object' ? { cached_output: rec.cached_output as CachedEffectOutput } : {}),
        ...(typeof rec.cached_output_omitted === 'boolean' ? { cached_output_omitted: rec.cached_output_omitted } : {}),
        ...(typeof rec.created_at === 'string' ? { created_at: rec.created_at } : {}),
        ...(typeof rec.expires_at === 'string' ? { expires_at: rec.expires_at } : {}),
        ...(typeof rec.recovery_reason === 'string' ? { recovery_reason: rec.recovery_reason } : {}),
        stage: rec.stage as EffectStage,
      });
    }
  }

  /** Non-COMMITTED bindings: operator reconciliation candidates (-> RECOVERY_REQUIRED). */
  listUncommitted(): EffectRecord[] {
    return [...this.byIdempotency.values()].filter((r) => r.stage !== 'COMMITTED').map((r) => ({ ...r }));
  }
}

/** Atomic snapshot write (tmp + rename). Corrupt/oversize input fails CLOSED. */
export function saveLedgerToFile(ledger: EffectLedger, path: string): void {
  const payload = JSON.stringify({ snapshot_version: 1, records: ledger.exportRecords() });
  if (Buffer.byteLength(payload, 'utf8') > SNAPSHOT_MAX_BYTES) {
    throw Errors.effect('ledger snapshot exceeds 4MB bound (investigate binding explosion)');
  }
  const tmp = `${path}.tmp`;
  writeFileSync(tmp, payload, 'utf8');
  renameSync(tmp, path);
}

/** Load + schema-validate. Missing file -> caller decides (engine treats as fresh). */
export function loadLedgerFromFile(path: string): EffectLedger {
  let raw: string;
  try {
    raw = readFileSync(path, 'utf8');
  } catch {
    throw Errors.effect(`ledger snapshot unreadable: ${path}`);
  }
  if (Buffer.byteLength(raw, 'utf8') > SNAPSHOT_MAX_BYTES) throw Errors.effect('ledger snapshot exceeds 4MB bound');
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

/** @deprecated Use AsyncBoundaryStore from core/store.ts for multi-replica store contracts. */
export interface DurableEffectStore {
  load(idempotency_key: string): Promise<EffectRecord | null>;
  save(rec: EffectRecord): Promise<void>;
}
