import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import type { ActionState, AgentRequest, Capability, Classification, PolicyFile, Receipt } from './types.js';
import { assertTransition } from './state-machine.js';
import { evaluate, policyHash, hashOf } from './policy.js';
import { resolveIdentity } from './identity.js';
import { narrowSelect, filterRows } from './transform.js';
import { isClassification, sinkAllowed } from './classification.js';
import { FlowSession } from './info-flow.js';
import { EffectLedger, loadLedgerFromFile, saveLedgerToFile } from './effects.js';
import { hashValue, signReceipt, defaultExpiry } from './receipts.js';
import { Errors } from './errors.js';
import { logger } from './logger.js';

export interface EngineOpts {
  policy: PolicyFile;
  privateKeyPem: string;
  publicKeyPem?: string;
  kid?: string;
  runtimeIdentity?: string;
  sinkMax?: Classification;
  /** Opt-in atomic snapshot of effect bindings (restart recovery; see effects.ts). */
  effectSnapshotPath?: string;
}

export interface EngineResult {
  state: ActionState;
  decision: string;
  effective_sql?: string;
  filtered_rows?: Record<string, unknown>[];
  receipt?: Receipt;
  trace: { from: ActionState; to: ActionState }[];
  reason: string;
}

export interface LiveExecutorContext {
  request: AgentRequest;
  capability: Capability;
  effectiveSql?: string;
  removedSqlFields: string[];
}

export interface LiveExecutorOutput<T = unknown> {
  rows?: Record<string, unknown>[];
  rowLabels?: Classification[];
  raw?: T;
}

export interface LiveEngineResult<T = unknown> extends EngineResult {
  capability: Capability;
  removed_sql_fields: string[];
  removed_response_fields: string[];
  raw?: T;
}

interface PreparedExecution {
  normalized: AgentRequest;
  id: { agent: string; tenant: string; delegation_chain: string[] };
  capability: Capability;
  decision: string;
  reason: string;
  policyHash: string;
  effectiveSql?: string;
  removedSqlFields: string[];
  trace: { from: ActionState; to: ActionState }[];
  state: ActionState;
  go: (to: ActionState) => void;
  audit: (event: string, extra?: Record<string, unknown>) => void;
}

/**
 * Deterministic enforcement pipeline:
 * RECEIVED->IDENTIFIED->NORMALIZED->AUTHORIZED->TRANSFORMED->EXECUTING->OBSERVED->FILTERED->COMMITTING->COMMITTED->RECEIPTED
 * READ effects skip external commit but still traverse states for audit uniformity.
 */
export class BoundaryEngine {
  private ledger: EffectLedger;
  constructor(private opts: EngineOpts) {
    if (opts.effectSnapshotPath && existsSync(opts.effectSnapshotPath)) {
      // Corrupt bindings fail CLOSED at boot, never silently start empty.
      this.ledger = loadLedgerFromFile(opts.effectSnapshotPath);
    } else {
      this.ledger = new EffectLedger();
    }
  }

  /** Operator introspection: outstanding (non-COMMITTED) bindings. */
  effectsPending(): number {
    return this.ledger.listUncommitted().length;
  }

  private snapshotEffects(requestId: string): void {
    if (!this.opts.effectSnapshotPath) return;
    try {
      saveLedgerToFile(this.ledger, this.opts.effectSnapshotPath);
    } catch (e) {
      // Post-commit: the provider call already happened, so failing the request
      // would lie. Log loudly; operator reconciles via receipts before restart.
      logger.error({ requestId, component: 'engine', event: 'effect-snapshot-failed', error: (e as Error).message });
    }
  }

  private step(trace: { from: ActionState; to: ActionState }[], from: ActionState, to: ActionState): void {
    assertTransition(from, to);
    trace.push({ from, to });
  }

  private checkEgress(dataLabel: Classification, capability: Capability, dest?: string): string | null {
    const sinkMax = this.opts.sinkMax ?? 'INTERNAL';
    const allowlist = capability.egress?.allowed_destinations;
    if (dest && allowlist !== undefined && !allowlist.includes(dest)) {
      return `egress denied: ${dest} not in capability destinations [${allowlist.join(', ')}]`;
    }
    const listed = !!dest && allowlist !== undefined && allowlist.includes(dest);
    if (!sinkAllowed(dataLabel, sinkMax) && !listed) {
      return `egress denied: ${dataLabel} data to ${dest ?? '(no destination)'} (sink cap ${sinkMax})`;
    }
    return null;
  }

  private prepareExecution(req: AgentRequest, precheckEgress: boolean): PreparedExecution {
    const trace: { from: ActionState; to: ActionState }[] = [];
    let s: ActionState = 'RECEIVED';
    // F19: every transition emits a machine-readable audit event (spec mandate).
    const audit = (event: string, extra: Record<string, unknown> = {}) => {
      logger.info({
        requestId: req.action_id, component: 'engine', event,
        principal: req.principal?.id, resource: req.resource, operation: req.operation,
        policy_version: this.opts.policy.policy_version, state: s, ...extra,
      });
    };
    const go = (to: ActionState) => { const from = s; this.step(trace, s, to); s = to; audit('transition', { from, to }); };

    // IDENTIFIED (F09): identity failure lands in INVALID with audit, never stuck silent.
    let id: { agent: string; tenant: string; delegation_chain: string[] };
    try {
      const resolved = resolveIdentity(req.principal);
      id = { agent: resolved.agent, tenant: resolved.tenant, delegation_chain: resolved.delegation_chain };
    } catch (e) {
      go('INVALID');
      audit('denial', { decision: 'INVALID', reason: (e as Error).message });
      throw e;
    }
    go('IDENTIFIED');

    // NORMALIZED (F10): classification allowlist enforced here (fail-closed INVALID).
    const normalized: AgentRequest = {
      ...req,
      sql: req.sql?.trim(),
      classification: req.classification ?? 'INTERNAL',
    };
    if (!normalized.operation || !normalized.resource) {
      go('INVALID');
      throw Errors.policy('operation and resource are required');
    }
    if (!isClassification(normalized.classification!)) {
      go('INVALID');
      audit('denial', { decision: 'INVALID', reason: `unknown classification ${String(normalized.classification)}` });
      throw Errors.policy(`unknown classification ${String(normalized.classification)}`);
    }
    go('NORMALIZED');

    // AUTHORIZED (U1 fail-closed): only ALLOW/TRANSFORM proceed.
    const evalr = evaluate(this.opts.policy, normalized);
    const hash = policyHash(this.opts.policy);
    if (evalr.decision === 'DENY') {
      go('DENIED');
      logger.info({ requestId: req.action_id, component: 'engine', event: 'denial', principal: id.agent, resource: normalized.resource, operation: normalized.operation, decision: 'DENY', state: s, reason: evalr.reason });
      throw Errors.auth(`DENY: ${evalr.reason}`);
    }
    if (evalr.decision === 'REQUIRE_APPROVAL' || evalr.decision === 'REQUIRE_STEP_UP') {
      go('DENIED');
      throw Errors.auth(`${evalr.decision}: approval required for ${normalized.operation} (no approval token presented; fail-closed I5)`);
    }
    if (!evalr.capability) {
      go('DENIED');
      logger.info({ requestId: req.action_id, component: 'engine', event: 'denial', principal: id.agent, resource: normalized.resource, operation: normalized.operation, decision: 'DENY', state: s, reason: 'null capability (fail-closed I1)' });
      throw Errors.auth(`DENY: null capability for ${normalized.operation} (fail-closed I1)`);
    }
    if (precheckEgress) {
      const egressErr = this.checkEgress(normalized.classification!, evalr.capability, normalized.destination);
      if (egressErr) {
        go('DENIED');
        audit('denial', { decision: 'DENY', reason: egressErr });
        throw Errors.dataPolicy(egressErr);
      }
    }
    go('AUTHORIZED');

    // TRANSFORMED (query narrowing): unsafe SQL -> TRANSFORMATION_ERROR (fail-closed)
    let effectiveSql = normalized.sql;
    let removedSqlFields: string[] = [];
    try {
      if (normalized.sql) {
        const cap = evalr.capability;
        const r = narrowSelect(normalized.sql, {
          allowed_fields: cap.constraints?.allowed_fields ?? [],
          max_rows: cap.constraints?.max_rows ?? 25,
          tenant_field: 'tenant',
          tenant_value: id.tenant,
        });
        effectiveSql = r.effective_sql;
        removedSqlFields = r.removed_fields;
      }
    } catch (e) {
      go('TRANSFORMATION_ERROR');
      throw e;
    }
    go('TRANSFORMED');

    return {
      normalized,
      id,
      capability: evalr.capability,
      decision: evalr.decision,
      reason: evalr.reason,
      policyHash: hash,
      effectiveSql,
      removedSqlFields,
      trace,
      get state() { return s; },
      go,
      audit,
    };
  }

  private observeFilterCommitReceipt(
    prep: PreparedExecution,
    backendRows: Record<string, unknown>[],
    rowLabels: Classification[],
    rawOutput?: unknown,
  ): { state: ActionState; filtered: Record<string, unknown>[]; removedResponseFields: string[]; receipt: Receipt } {
    const { normalized, capability, decision, policyHash: hash, effectiveSql, go } = prep;

    // OBSERVED (F04): session label = max(request label, row labels).
    const session = new FlowSession(normalized.action_id || randomUUID());
    session.ingest(normalized.classification!, normalized.resource);
    for (const rl of rowLabels) {
      if (!isClassification(rl)) {
        go('RESPONSE_POLICY_ERROR');
        throw Errors.dataPolicy(`unknown row classification ${String(rl)}`);
      }
      session.ingest(rl, `${normalized.resource}:row`);
    }
    go('OBSERVED');

    // FILTERED (response filtering + egress check, U3 deny-by-default)
    const allowed = capability.constraints?.allowed_fields ?? [];
    const { filtered, removed: removedResponseFields } = filterRows(backendRows, allowed);
    const egressErr = this.checkEgress(session.current(), capability, normalized.destination);
    if (egressErr) {
      go('RESPONSE_POLICY_ERROR');
      throw Errors.dataPolicy(egressErr);
    }
    go('FILTERED');

    // COMMITTING (effect lifecycle for WRITE-like ops)
    const effectType = capability.effects?.type ?? 'READ';
    const isWrite = effectType !== 'READ' && effectType !== 'OBSERVE';
    let effectStatus = 'NO_EFFECT';
    if (isWrite) {
      go('COMMITTING');
      const rec = this.ledger.authorize(normalized.idempotency_key ?? `${normalized.action_id}`);
      if (rec.stage === 'COMMITTED') {
        logger.info({ requestId: normalized.action_id, component: 'engine', event: 'effect-replay-bound', effect_id: rec.effect_id });
        effectStatus = 'COMMITTED';
        go('COMMITTED');
      } else if (rec.stage !== 'AUTHORIZED') {
        this.ledger.markUncertain(rec, `duplicate submission while ${rec.stage}`);
        go('RECOVERY_REQUIRED');
        throw Errors.effect(`uncertain effect state for idempotency_key (already ${rec.stage}); operator recovery required`);
      } else {
        this.ledger.reserve(rec);
        this.ledger.executed(rec, `backend:${normalized.operation}`);
        this.ledger.verify(rec, true);
        this.ledger.commit(rec);
        this.snapshotEffects(normalized.action_id);
        effectStatus = 'COMMITTED';
        go('COMMITTED');
      }
    } else {
      go('COMMITTING');
      go('COMMITTED');
      effectStatus = 'READ_COMMITTED';
    }

    // RECEIPTED
    const nowIso = new Date().toISOString();
    const unsigned = {
      receipt_version: '1' as const,
      action_id: normalized.action_id,
      principal: normalized.principal.id,
      capability: capability.id ?? 'none',
      resource: normalized.resource,
      operation: normalized.operation,
      policy_hash: hash,
      input_hash: hashOf({ sql: normalized.sql, args: normalized.args }),
      effective_request_hash: hashOf({ sql: effectiveSql }),
      output_hash: hashValue(rawOutput !== undefined && backendRows.length === 0 ? rawOutput : filtered),
      decision: decision as Receipt['decision'],
      effect_status: effectStatus,
      timestamp: nowIso,
      expires_at: defaultExpiry(nowIso, 24),
      runtime_identity: this.opts.runtimeIdentity ?? 'boundary-local-v0.1',
      kid: this.opts.kid ?? 'v0.1-local',
    };
    let receipt: Receipt;
    try {
      const signature = signReceipt(unsigned, this.opts.privateKeyPem);
      receipt = { ...unsigned, signature };
    } catch {
      go('RECEIPT_ERROR');
      throw Errors.receipt('receipt signing failed');
    }
    go('RECEIPTED');

    return { state: prep.state, filtered, removedResponseFields, receipt };
  }

  execute(req: AgentRequest, backendRows: Record<string, unknown>[] = [], rowLabels: Classification[] = []): EngineResult {
    const prep = this.prepareExecution(req, false);
    prep.go('EXECUTING');
    const done = this.observeFilterCommitReceipt(prep, backendRows, rowLabels);
    return {
      state: done.state,
      decision: prep.decision,
      effective_sql: prep.effectiveSql,
      filtered_rows: done.filtered,
      receipt: done.receipt,
      trace: prep.trace,
      reason: `${prep.reason}; removed_fields=[${prep.removedSqlFields.join(',')}]`,
    };
  }

  /**
   * Async live execution: enforces identity, policy, egress allowlists, and SQL narrowing
   * BEFORE calling `executor`, then filters returned data and signs an Ed25519 receipt.
   */
  async executeLive<T = unknown>(
    req: AgentRequest,
    executor: (ctx: LiveExecutorContext) => Promise<LiveExecutorOutput<T>> | LiveExecutorOutput<T>,
  ): Promise<LiveEngineResult<T>> {
    const prep = this.prepareExecution(req, true);
    prep.go('EXECUTING');

    let execOut: LiveExecutorOutput<T>;
    try {
      execOut = await executor({
        request: prep.normalized,
        capability: prep.capability,
        effectiveSql: prep.effectiveSql,
        removedSqlFields: prep.removedSqlFields,
      });
    } catch (e) {
      prep.go('EXECUTION_ERROR');
      prep.audit('denial', { decision: 'EXECUTION_ERROR', reason: (e as Error).message });
      throw e;
    }

    const rows = execOut.rows ?? [];
    const rowLabels = execOut.rowLabels ?? [];
    const done = this.observeFilterCommitReceipt(prep, rows, rowLabels, execOut.raw);
    return {
      state: done.state,
      decision: prep.decision,
      capability: prep.capability,
      effective_sql: prep.effectiveSql,
      filtered_rows: done.filtered,
      raw: execOut.raw,
      removed_sql_fields: prep.removedSqlFields,
      removed_response_fields: done.removedResponseFields,
      receipt: done.receipt,
      trace: prep.trace,
      reason: `${prep.reason}; removed_fields=[${prep.removedSqlFields.join(',')}]`,
    };
  }
}
