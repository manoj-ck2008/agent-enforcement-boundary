// Pluggable durability store for effects, consumed approval nonces, and receipt hash-chain state.
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { Errors } from './errors.js';
import type { EffectRecord } from './effects.js';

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
  markApprovalConsumed(approvalId: string): void;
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

export class MemoryBoundaryStore implements BoundaryStore {
  private effects = new Map<string, EffectRecord>();
  private approvals = new Set<string>();
  private chainHead: ReceiptChainHead = { sequence: 0, lastReceiptHash: null };

  constructor(private readonly maxEntries = 10_000) {}

  getEffect(idempotencyKey: string): EffectRecord | null {
    return this.effects.get(idempotencyKey) ?? null;
  }

  putEffect(rec: EffectRecord): void {
    if (!this.effects.has(rec.idempotency_key) && this.effects.size >= this.maxEntries) {
      for (const [k, v] of this.effects) {
        if (v.stage === 'COMMITTED' || v.stage === 'FAILED') {
          this.effects.delete(k);
          break;
        }
      }
    }
    this.effects.delete(rec.idempotency_key);
    this.effects.set(rec.idempotency_key, { ...rec });
  }

  listEffects(): EffectRecord[] {
    return [...this.effects.values()].map((r) => ({ ...r }));
  }

  hasConsumedApproval(approvalId: string): boolean {
    return this.approvals.has(approvalId);
  }

  markApprovalConsumed(approvalId: string): void {
    if (this.approvals.size >= this.maxEntries) {
      const oldest = this.approvals.values().next().value;
      if (oldest !== undefined) this.approvals.delete(oldest);
    }
    this.approvals.add(approvalId);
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
  chain_head: ReceiptChainHead;
}

const MAX_STORE_BYTES = 8 * 1024 * 1024;

/**
 * Atomic JSON file store (`tmp` + `rename`) persisting effects, consumed approval nonces,
 * and receipt chain head across process restarts. Fails closed on corrupt snapshots.
 */
export class JsonFileBoundaryStore implements BoundaryStore {
  private readonly mem: MemoryBoundaryStore;
  private readonly maxApprovals: number;
  private approvalsCache = new Set<string>();

  constructor(private readonly filePath: string, maxEntries = 10_000) {
    this.mem = new MemoryBoundaryStore(maxEntries);
    this.maxApprovals = maxEntries;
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
      this.mem.putEffect(eff);
    }
    for (const id of snap.consumed_approvals) {
      if (typeof id === 'string') {
        this.mem.markApprovalConsumed(id);
        this.approvalsCache.add(id);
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
    const snap: StoreFileSnapshot = {
      store_version: 1,
      effects: this.mem.listEffects(),
      consumed_approvals: [...this.approvalsCache],
      chain_head: this.mem.getChainHead(),
    };
    const payload = JSON.stringify(snap);
    if (Buffer.byteLength(payload, 'utf8') > MAX_STORE_BYTES) {
      throw Errors.effect('boundary store snapshot exceeds 8MB limit');
    }
    const tmp = `${this.filePath}.tmp`;
    writeFileSync(tmp, payload, 'utf8');
    renameSync(tmp, this.filePath);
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

  markApprovalConsumed(approvalId: string): void {
    this.mem.markApprovalConsumed(approvalId);
    if (this.approvalsCache.size >= this.maxApprovals) {
      const oldest = this.approvalsCache.values().next().value;
      if (oldest !== undefined) this.approvalsCache.delete(oldest);
    }
    this.approvalsCache.add(approvalId);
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
