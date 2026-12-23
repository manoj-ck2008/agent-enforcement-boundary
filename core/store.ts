// Pluggable durability store for effects, consumed approval nonces, and receipt hash-chain state.
import { randomUUID } from 'node:crypto';
import { existsSync, readFileSync, renameSync, writeFileSync, unlinkSync } from 'node:fs';
import { Errors } from './errors.js';
import type { EffectRecord, EffectStage } from './effects.js';

export interface ReceiptChainHead {
  sequence: number;
  lastReceiptHash: string | null;
}

/** Synchronous in-process / local-disk durability store for effects, approval nonces, and receipt chain head. */
export interface BoundaryStore {
  getEffect(idempotencyKey: string): EffectRecord | null;
  putEffect(rec: EffectRecord): void;
  listEffects(): EffectRecord[];
  hasConsumedApproval(approvalId: string): boolean;
  markApprovalConsumed(approvalId: string, expiresAtMs?: number): void;
  getChainHead(): ReceiptChainHead;
  setChainHead(head: ReceiptChainHead): void;
}

/** Async durability contract for external multi-replica backends (Postgres / Redis / SQLite). */
export interface AsyncBoundaryStore {
  getEffect(idempotencyKey: string): Promise<EffectRecord | null>;
  putEffect(rec: EffectRecord): Promise<void>;
  hasConsumedApproval(approvalId: string): Promise<boolean>;
  markApprovalConsumed(approvalId: string): Promise<void>;
  getChainHead(): Promise<ReceiptChainHead>;
  setChainHead(head: ReceiptChainHead): Promise<void>;
}

const VALID_STAGES = new Set<EffectStage>(['AUTHORIZED', 'RESERVED', 'EXECUTED', 'VERIFIED', 'COMMITTED', 'FAILED']);

export class MemoryBoundaryStore implements BoundaryStore {
  private effects = new Map<string, EffectRecord>();
  private approvals = new Map<string, number>();
  private chainHead: ReceiptChainHead = { sequence: 0, lastReceiptHash: null };

  constructor(private readonly maxEntries = 10_000) {}

  getEffect(idempotencyKey: string): EffectRecord | null {
    return this.effects.get(idempotencyKey) ?? null;
  }

  putEffect(rec: EffectRecord): void {
    if (!this.effects.has(rec.idempotency_key) && this.effects.size >= this.maxEntries) {
      let evicted = false;
      for (const [k, v] of this.effects) {
        if (v.stage === 'COMMITTED' || v.stage === 'FAILED') {
          this.effects.delete(k);
          evicted = true;
          break;
        }
      }
      if (!evicted) {
        throw Errors.effect('boundary store capacity exhausted by uncommitted in-flight records');
      }
    }
    this.effects.delete(rec.idempotency_key);
    this.effects.set(rec.idempotency_key, { ...rec });
  }

  listEffects(): EffectRecord[] {
    return [...this.effects.values()].map((r) => ({ ...r }));
  }

  private pruneExpiredApprovals(now = Date.now()): void {
    for (const [id, exp] of this.approvals) {
      if (exp > 0 && now > exp) {
        this.approvals.delete(id);
      }
    }
  }

  hasConsumedApproval(approvalId: string): boolean {
    const exp = this.approvals.get(approvalId);
    if (exp === undefined) return false;
    if (exp > 0 && Date.now() > exp) {
      this.approvals.delete(approvalId);
      return false;
    }
    return true;
  }

  markApprovalConsumed(approvalId: string, expiresAtMs = 0): void {
    this.pruneExpiredApprovals();
    if (!this.approvals.has(approvalId) && this.approvals.size >= this.maxEntries) {
      throw Errors.effect('consumed approval store capacity exhausted by unexpired nonces');
    }
    this.approvals.set(approvalId, expiresAtMs);
  }

  listApprovalExpiries(): Record<string, number> {
    const out: Record<string, number> = {};
    for (const [id, exp] of this.approvals) {
      out[id] = exp;
    }
    return out;
  }

  getChainHead(): ReceiptChainHead {
    return { ...this.chainHead };
  }

  setChainHead(head: ReceiptChainHead): void {
    this.chainHead = { ...head };
  }
}

interface StoreFileSnapshot {
  store_version: 1;
  effects: EffectRecord[];
  consumed_approvals: string[];
  approval_expiries?: Record<string, number>;
  chain_head: ReceiptChainHead;
}

const MAX_STORE_BYTES = 8 * 1024 * 1024;

function validateEffectRecord(raw: unknown): EffectRecord {
  if (raw === null || typeof raw !== 'object') {
    throw Errors.config('boundary store effect record MUST be an object');
  }
  const rec = raw as Record<string, unknown>;
  for (const k of ['authorization_id', 'effect_id', 'idempotency_key', 'stage'] as const) {
    if (typeof rec[k] !== 'string' || (rec[k] as string).length === 0) {
      throw Errors.config(`boundary store effect field ${k} is required`);
    }
  }
  if (!VALID_STAGES.has(rec.stage as EffectStage)) {
    throw Errors.config(`boundary store effect stage invalid: ${String(rec.stage)}`);
  }
  return rec as unknown as EffectRecord;
}

/**
 * Atomic JSON file store (unique `tmp` + `rename`) persisting effects, consumed approval nonces,
 * and receipt chain head across process restarts. Fails closed on corrupt snapshots.
 */
export class JsonFileBoundaryStore implements BoundaryStore {
  private readonly mem: MemoryBoundaryStore;

  constructor(private readonly filePath: string, maxEntries = 10_000) {
    this.mem = new MemoryBoundaryStore(maxEntries);
    if (existsSync(filePath)) {
      this.loadFromDisk();
    }
  }

  private loadFromDisk(): void {
    let raw: string;
    try {
      raw = readFileSync(this.filePath, 'utf8');
    } catch {
      throw Errors.config(`boundary store unreadable: ${this.filePath}`);
    }
    if (Buffer.byteLength(raw, 'utf8') > MAX_STORE_BYTES) {
      throw Errors.config('boundary store exceeds 8MB limit');
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw Errors.config(`boundary store is corrupt JSON: ${this.filePath}`);
    }
    if (
      parsed === null ||
      typeof parsed !== 'object' ||
      (parsed as StoreFileSnapshot).store_version !== 1 ||
      !Array.isArray((parsed as StoreFileSnapshot).effects) ||
      !Array.isArray((parsed as StoreFileSnapshot).consumed_approvals)
    ) {
      throw Errors.config(`boundary store schema invalid: ${this.filePath}`);
    }
    const snap = parsed as StoreFileSnapshot;
    for (const eff of snap.effects) {
      this.mem.putEffect(validateEffectRecord(eff));
    }
    const expiries = snap.approval_expiries ?? {};
    for (const id of snap.consumed_approvals) {
      if (typeof id === 'string') {
        const exp = typeof expiries[id] === 'number' ? expiries[id] : 0;
        this.mem.markApprovalConsumed(id, exp);
      }
    }
    if (snap.chain_head && typeof snap.chain_head.sequence === 'number') {
      this.mem.setChainHead({
        sequence: snap.chain_head.sequence,
        lastReceiptHash: snap.chain_head.lastReceiptHash ?? null,
      });
    }
  }

  private flush(): void {
    const approvalExpiries = this.mem.listApprovalExpiries();
    const snap: StoreFileSnapshot = {
      store_version: 1,
      effects: this.mem.listEffects(),
      consumed_approvals: Object.keys(approvalExpiries),
      approval_expiries: approvalExpiries,
      chain_head: this.mem.getChainHead(),
    };
    const payload = JSON.stringify(snap);
    if (Buffer.byteLength(payload, 'utf8') > MAX_STORE_BYTES) {
      throw Errors.effect('boundary store snapshot exceeds 8MB limit');
    }
    const tmp = `${this.filePath}.${process.pid}.${randomUUID()}.tmp`;
    try {
      writeFileSync(tmp, payload, 'utf8');
      renameSync(tmp, this.filePath);
    } catch (e) {
      try {
        unlinkSync(tmp);
      } catch {
        // ignore cleanup errors
      }
      throw e;
    }
  }

  getEffect(idempotencyKey: string): EffectRecord | null {
    return this.mem.getEffect(idempotencyKey);
  }

  putEffect(rec: EffectRecord): void {
    this.mem.putEffect(rec);
    this.flush();
  }

  listEffects(): EffectRecord[] {
    return this.mem.listEffects();
  }

  hasConsumedApproval(approvalId: string): boolean {
    return this.mem.hasConsumedApproval(approvalId);
  }

  markApprovalConsumed(approvalId: string, expiresAtMs = 0): void {
    this.mem.markApprovalConsumed(approvalId, expiresAtMs);
    this.flush();
  }

  getChainHead(): ReceiptChainHead {
    return this.mem.getChainHead();
  }

  setChainHead(head: ReceiptChainHead): void {
    this.mem.setChainHead(head);
    this.flush();
  }
}
