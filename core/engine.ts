import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import type { ActionState, AgentRequest, Classification, PolicyFile, Receipt } from './types.js';
import { assertTransition } from './state-machine.js';
import { evaluate, policyHash, hashOf } from './policy.js';
import { resolveIdentity } from './identity.js';
import { narrowSelect, filterRows } from './transform.js';
import { sinkAllowed } from './classification.js';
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

/**
 * Deterministic enforcement pipeline:
 * RECEIVED→IDENTIFIED→NORMALIZED→AUTHORIZED→TRANSFORMED→EXECUTING→OBSERVED→FILTERED→COMMITTING→COMMITTED→RECEIPTED
 * READ effects skip external commit but still traverse states for audit uniformity.
 */
export class BoundaryEngine {
  private ledger: EffectLedger;
  constructor(private opts: EngineOpts) {
    if (opts.effectSnapshotPath && existsSync(opts.effectSnapshotPath)) {
      // Corrupt bindings fail CLOSED at boot — never silently start empty.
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

    // AUTHORIZED — U1 fail-closed: only ALLOW/TRANSFORM proceed. REQUIRE_APPROVAL /
    // REQUIRE_STEP_UP MUST NOT execute without an explicit approval token path (future).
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

    // FILTERED (response filtering + egress check) — U3 deny-by-default:
    // data above sink cap MUST NOT cross, even when capability egress allowlist is undefined.
    const allowed = evalr.capability?.constraints?.allowed_fields ?? [];
    const { filtered, removed: removedResp } = filterRows(backendRows, allowed);
    const sinkMax = this.opts.sinkMax ?? 'INTERNAL';
    const dataLabel = session.current();
    const dest = normalized.destination;
    const destPermitted = dest ? (evalr.capability?.egress?.allowed_destinations ?? []).includes(dest) : true;
    if (!sinkAllowed(dataLabel, sinkMax) && !destPermitted) {
      go('RESPONSE_POLICY_ERROR');
      throw Errors.dataPolicy(`egress denied: ${dataLabel} data to ${dest ?? '(no destination)'} (sink cap ${sinkMax})`);
    }
    if (!sinkAllowed(dataLabel, sinkMax) && sinkMax !== dataLabel && !dest) {
      // No destination permit can cure over-classified data without explicit egress grant.
      go('RESPONSE_POLICY_ERROR');
      throw Errors.dataPolicy(`egress denied: ${dataLabel} exceeds sink cap ${sinkMax} (I4)`);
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
      if (rec.stage === 'COMMITTED') {
        // Idempotent replay: same key binds the SAME effect — no duplicate provider call.
        logger.info({ requestId: req.action_id, component: 'engine', event: 'effect-replay-bound', effect_id: rec.effect_id });
        effectStatus = 'COMMITTED';
        go('COMMITTED');
        s = 'COMMITTED';
      } else if (rec.stage !== 'AUTHORIZED') {
        // Mid-flight or failed binding for this key: uncertain outcome (concurrent
        // submit, crash between stages). Never guess — operator recovery required.
        go('RECOVERY_REQUIRED');
        throw Errors.effect(`uncertain effect state for idempotency_key (already ${rec.stage}); operator recovery required`);
      } else {
        this.ledger.reserve(rec);
        this.ledger.executed(rec, `backend:${req.operation}`);
        this.ledger.verify(rec, true);
        this.ledger.commit(rec);
        this.snapshotEffects(req.action_id);
        effectStatus = 'COMMITTED';
        s = 'COMMITTED';
      }
    } else {
      this.step(trace, s, 'COMMITTING');
      s = 'COMMITTING';
      this.step(trace, s, 'COMMITTED');
      s = 'COMMITTED';
      effectStatus = 'READ_COMMITTED';
    }

    // RECEIPTED
    const nowIso = new Date().toISOString();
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

    return {
      state: s, decision: evalr.decision, effective_sql: effectiveSql,
      filtered_rows: filtered, receipt, trace,
      reason: `${evalr.reason}; removed_fields=[${removed.join(',')}]`,
    };
  }
}
