import { randomUUID } from 'node:crypto';
import type { ActionState, AgentRequest, Classification, PolicyFile, Receipt } from './types.js';
import { assertTransition } from './state-machine.js';
import { evaluate, policyHash, hashOf } from './policy.js';
import { resolveIdentity } from './identity.js';
import { narrowSelect, filterRows } from './transform.js';
import { sinkAllowed } from './classification.js';
import { FlowSession } from './info-flow.js';
import { EffectLedger } from './effects.js';
import { hashValue, signReceipt } from './receipts.js';
import { Errors } from './errors.js';

export interface EngineOpts {
  policy: PolicyFile;
  privateKeyPem: string;
  publicKeyPem?: string;
  kid?: string;
  runtimeIdentity?: string;
  sinkMax?: Classification;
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

/**
 * Deterministic enforcement pipeline:
 * RECEIVED→IDENTIFIED→NORMALIZED→AUTHORIZED→TRANSFORMED→EXECUTING→OBSERVED→FILTERED→COMMITTING→COMMITTED→RECEIPTED
 * READ effects skip external commit but still traverse states for audit uniformity.
 */
export class BoundaryEngine {
  private ledger = new EffectLedger();
  constructor(private opts: EngineOpts) {}

  private step(trace: { from: ActionState; to: ActionState }[], from: ActionState, to: ActionState): void {
    assertTransition(from, to);
    trace.push({ from, to });
  }

  execute(req: AgentRequest, backendRows: Record<string, unknown>[] = []): EngineResult {
    const trace: { from: ActionState; to: ActionState }[] = [];
    let s: ActionState = 'RECEIVED';
    const go = (to: ActionState) => { this.step(trace, s, to); s = to; };

    // IDENTIFIED
    const id = resolveIdentity(req.principal);
    go('IDENTIFIED');

    // NORMALIZED (minimal normalization: trim SQL, default classification)
    const normalized = { ...req, sql: req.sql?.trim(), classification: req.classification ?? 'INTERNAL' as Classification };
    if (!normalized.operation || !normalized.resource) { go('INVALID'); throw Errors.policy('operation and resource are required'); }
    go('NORMALIZED');

    // AUTHORIZED
    const evalr = evaluate(this.opts.policy, normalized);
    const hash = policyHash(this.opts.policy);
    if (evalr.decision === 'DENY') {
      go('DENIED');
      throw Errors.auth(`DENY: ${evalr.reason}`);
    }
    go('AUTHORIZED');

    // TRANSFORMED (query narrowing) — unsafe → TRANSFORMATION_ERROR (fail-closed)
    let effectiveSql = normalized.sql;
    let removed: string[] = [];
    try {
      if (normalized.sql && evalr.capability) {
        const cap = evalr.capability;
        const r = narrowSelect(normalized.sql, {
          allowed_fields: cap.constraints?.allowed_fields ?? [],
          max_rows: cap.constraints?.max_rows ?? 25,
          tenant_field: 'tenant',
          tenant_value: id.tenant,
        });
        effectiveSql = r.effective_sql;
        removed = r.removed_fields;
      }
    } catch (e) {
      go('TRANSFORMATION_ERROR');
      throw e;
    }
    go('TRANSFORMED');

    // EXECUTING (backend sees ONLY effective request; here injected rows simulate backend)
    go('EXECUTING');

    // OBSERVED
    const session = new FlowSession(req.action_id || randomUUID());
    session.ingest(normalized.classification, normalized.resource);
    go('OBSERVED');

    // FILTERED (response filtering + egress check)
    const allowed = evalr.capability?.constraints?.allowed_fields ?? [];
    const { filtered, removed: removedResp } = filterRows(backendRows, allowed);
    const sinkMax = this.opts.sinkMax ?? 'INTERNAL';
    if (!sinkAllowed(session.current(), sinkMax) && normalized.destination && !(evalr.capability?.egress?.allowed_destinations ?? []).includes(normalized.destination)) {
      go('RESPONSE_POLICY_ERROR');
      throw Errors.dataPolicy(`egress denied: ${session.current()} data to ${normalized.destination} (sink cap ${sinkMax})`);
    }
    void removedResp;
    go('FILTERED');

    // COMMITTING (effect lifecycle for WRITE-like ops)
    const effectType = evalr.capability?.effects?.type ?? 'READ';
    const isWrite = effectType !== 'READ' && effectType !== 'OBSERVE';
    let effectStatus = 'NO_EFFECT';
    if (isWrite) {
      go('COMMITTING');
      const rec = this.ledger.authorize(req.idempotency_key ?? `${req.action_id}`);
      this.ledger.reserve(rec);
      this.ledger.executed(rec, `backend:${req.operation}`);
      this.ledger.verify(rec, true);
      this.ledger.commit(rec);
      effectStatus = 'COMMITTED';
      s = 'COMMITTED';
    } else {
      this.step(trace, s, 'COMMITTING');
      s = 'COMMITTING';
      this.step(trace, s, 'COMMITTED');
      s = 'COMMITTED';
      effectStatus = 'READ_COMMITTED';
    }

    // RECEIPTED
    const unsigned = {
      receipt_version: '1' as const,
      action_id: req.action_id,
      principal: req.principal.id,
      capability: evalr.capability?.id ?? 'none',
      resource: req.resource,
      operation: req.operation,
      policy_hash: hash,
      input_hash: hashOf({ sql: normalized.sql, args: normalized.args }),
      effective_request_hash: hashOf({ sql: effectiveSql }),
      output_hash: hashValue(filtered),
      decision: evalr.decision,
      effect_status: effectStatus,
      timestamp: new Date().toISOString(),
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

    return {
      state: s, decision: evalr.decision, effective_sql: effectiveSql,
      filtered_rows: filtered, receipt, trace,
      reason: `${evalr.reason}; removed_fields=[${removed.join(',')}]`,
    };
  }
}
