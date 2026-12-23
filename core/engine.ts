import { randomUUID, createPublicKey } from 'node:crypto';
import { existsSync } from 'node:fs';
import type { ActionState, AgentRequest, AuditEvent, AuditEventType, Capability, Classification, PolicyFile, Receipt } from './types.js';
import { assertTransition } from './state-machine.js';
import { evaluate, policyHash, hashOf, validatePolicy } from './policy.js';
import { resolveIdentity } from './identity.js';
import { narrowSelect, filterRows, maskJsonFields } from './transform.js';
import { isClassification, sinkAllowed } from './classification.js';
import { FlowSession } from './info-flow.js';
import { EffectLedger, loadLedgerFromFile, saveLedgerToFile, type EffectRecord } from './effects.js';
import { verifyApprovalToken } from './approval.js';
import { hashValue, signReceipt, defaultExpiry } from './receipts.js';
import { Errors } from './errors.js';
import { createLogger, type Logger, type LogLevel } from './logger.js';
import { makeAuditEvent } from './audit.js';
import type { BoundaryStore } from './store.js';
import type { PolicyProvider } from './policy-provider.js';

export interface EngineOpts {
  policy: PolicyFile;
  privateKeyPem: string;
  publicKeyPem?: string;
  kid?: string;
  runtimeIdentity?: string;
  sinkMax?: Classification;
  /** Opt-in atomic snapshot of effect bindings (restart recovery; see effects.ts). */
  effectSnapshotPath?: string;
  /** Allow outbound http.* requests when a rule omits egress.allowed_destinations (default false = fail-closed). */
  allowUnlistedHttpEgress?: boolean;
  /** Public key used to verify human ApprovalTokens (defaults to publicKeyPem or derived from privateKeyPem). */
  approvalPublicKeyPem?: string;
  /** Per-engine log threshold (default 'info', or 'silent' in createBoundary SDK). */
  logLevel?: LogLevel;
  /** Optional structured audit hook invoked on every state transition, denial, approval, effect, and receipt. */
  onAuditEvent?: (event: AuditEvent) => void;
  /** Pluggable durability store for effects, consumed approval nonces, and receipt chain head. */
  store?: BoundaryStore;
  /** Optional dynamic policy provider seam. */
  policyProvider?: PolicyProvider;
  /** Validate policy schema on engine construction (enabled in createBoundary & CLI). */
  validatePolicyOnInit?: boolean;
}

export interface EngineResult {
  state: ActionState;
  decision: string;
  effective_sql?: string;
  filtered_rows?: Record<string, unknown>[];
  receipt?: Receipt;
  trace: { from: ActionState; to: ActionState }[];
  reason: string;
  replayed?: boolean;
  cached_output_omitted?: boolean;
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
  /** Optional canonical payload to hash into receipt.output_hash when `raw` is a non-enumerable handle (e.g. Fetch Response). */
  outputHashPayload?: unknown;
}

export interface LiveEngineResult<T = unknown> extends EngineResult {
  capability: Capability;
  removed_sql_fields: string[];
  removed_response_fields: string[];
  raw?: T;
  replayed: boolean;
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
  isWrite: boolean;
  reservedEffect?: EffectRecord;
  replayedEffect?: EffectRecord;
  approvalId?: string;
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
  private consumedApprovals = new Map<string, number>();
  private readonly approvalPubKey: string;
  private readonly log: Logger;
  private sequence = 0;
  private lastReceiptHash: string | null = null;

  constructor(private opts: EngineOpts) {
    if (opts.validatePolicyOnInit) {
      const errs = validatePolicy(opts.policy);
      if (errs.length > 0) {
        throw Errors.policy(`invalid policy: ${errs.join('; ')}`);
      }
    }
    if (opts.store) {
      this.ledger = new EffectLedger({ store: opts.store });
      const head = opts.store.getChainHead();
      this.sequence = head.sequence;
      this.lastReceiptHash = head.lastReceiptHash;
    } else if (opts.effectSnapshotPath && existsSync(opts.effectSnapshotPath)) {
      // Corrupt bindings fail CLOSED at boot, never silently start empty.
      this.ledger = loadLedgerFromFile(opts.effectSnapshotPath);
    } else {
      this.ledger = new EffectLedger();
    }
    this.approvalPubKey =
      opts.approvalPublicKeyPem ??
      opts.publicKeyPem ??
      createPublicKey(opts.privateKeyPem).export({ type: 'spki', format: 'pem' }).toString();
    this.log = createLogger(opts.logLevel);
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
      this.log.error({ requestId, component: 'engine', event: 'effect-snapshot-failed', error: (e as Error).message });
    }
  }

  private step(trace: { from: ActionState; to: ActionState }[], from: ActionState, to: ActionState): void {
    assertTransition(from, to);
    trace.push({ from, to });
  }

  private checkEgress(
    dataLabel: Classification,
    capability: Capability,
    dest?: string,
    resource?: string,
    operation?: string,
  ): string | null {
    const sinkMax = this.opts.sinkMax ?? 'INTERNAL';
    const allowlist = capability.egress?.allowed_destinations;
    const isHttp = resource === 'http-endpoint' || (operation?.startsWith('http.') ?? false);
    if (isHttp && allowlist === undefined && !this.opts.allowUnlistedHttpEgress) {
      return `egress denied: outbound HTTP requires explicit egress.allowed_destinations on rule (fail-closed I4)`;
    }
    const normalizedDest = dest?.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
    const normalizedAllowlist = allowlist?.map((d) => d.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, ''));
    if (normalizedDest && normalizedAllowlist !== undefined && !normalizedAllowlist.includes(normalizedDest)) {
      return `egress denied: ${dest} not in capability destinations [${allowlist!.join(', ')}]`;
    }
    const capMax = capability.data_policy?.maximum_classification;
    if (capMax && !sinkAllowed(dataLabel, capMax)) {
      return `egress denied: ${dataLabel} data exceeds capability maximum_classification ${capMax}`;
    }
    const listed = !!normalizedDest && normalizedAllowlist !== undefined && normalizedAllowlist.includes(normalizedDest);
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
      this.log.info({
        requestId: req.action_id, component: 'engine', event,
        principal: req.principal?.id, resource: req.resource, operation: req.operation,
        policy_version: this.opts.policy.policy_version, state: s, ...extra,
      });
      if (this.opts.onAuditEvent) {
        const knownEvents = new Set<AuditEventType>([
          'authorization', 'denial', 'transformation', 'data-filter',
          'effect', 'approval', 'delegation', 'policy-change',
          'receipt', 'security-violation', 'transition',
        ]);
        const evType: AuditEventType = knownEvents.has(event as AuditEventType) ? (event as AuditEventType) : 'transition';
        this.opts.onAuditEvent(makeAuditEvent(evType, {
          request_id: req.action_id,
          component: 'engine',
          principal: req.principal?.id,
          resource: req.resource,
          operation: req.operation,
          policy_version: this.opts.policy.policy_version,
          decision: typeof extra.decision === 'string' ? extra.decision : undefined,
          state: s,
          detail: extra,
        }));
      }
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
    const evalr = this.opts.policyProvider
      ? this.opts.policyProvider.evaluate(this.opts.policy, normalized)
      : evaluate(this.opts.policy, normalized);
    const hash = policyHash(this.opts.policy);
    if (evalr.decision === 'DENY') {
      go('DENIED');
      audit('denial', { decision: 'DENY', reason: evalr.reason });
      throw Errors.auth(`DENY: ${evalr.reason}`);
    }
    let approvalId: string | undefined;
    let pendingApproval: { id: string; approver: string; expiresAtMs: number } | undefined;
    if (evalr.decision === 'REQUIRE_APPROVAL' || evalr.decision === 'REQUIRE_STEP_UP') {
      const token = normalized.approval_token;
      if (!token) {
        go('DENIED');
        audit('denial', { decision: 'DENY', reason: 'no approval token presented' });
        throw Errors.auth(`${evalr.decision}: approval required for ${normalized.operation} (no approval token presented; fail-closed I5)`);
      }
      const cachedExp = this.consumedApprovals.get(token.approval_id);
      if (cachedExp !== undefined && (cachedExp === 0 || Date.now() <= cachedExp)) {
        go('DENIED');
        audit('denial', { decision: 'DENY', reason: `approval_id ${token.approval_id} already consumed (replay blocked, I5)` });
        throw Errors.auth(`DENY: approval_id ${token.approval_id} already consumed (fail-closed I5)`);
      }
      if (this.opts.store?.hasConsumedApproval(token.approval_id)) {
        go('DENIED');
        audit('denial', { decision: 'DENY', reason: `approval_id ${token.approval_id} already consumed (replay blocked, I5)` });
        throw Errors.auth(`DENY: approval_id ${token.approval_id} already consumed (fail-closed I5)`);
      }
      const check = verifyApprovalToken(token, normalized, hash, this.approvalPubKey);
      if (!check.ok) {
        go('DENIED');
        audit('denial', { decision: 'DENY', reason: check.reason });
        throw Errors.auth(`DENY: invalid approval token (${check.reason}; fail-closed I5)`);
      }
      const parsedExp = Date.parse(token.expires_at);
      pendingApproval = {
        id: token.approval_id,
        approver: token.approver,
        expiresAtMs: Number.isNaN(parsedExp) ? 0 : parsedExp,
      };
      approvalId = token.approval_id;
    }
    if (!evalr.capability) {
      go('DENIED');
      audit('denial', { decision: 'DENY', reason: 'null capability (fail-closed I1)' });
      throw Errors.auth(`DENY: null capability for ${normalized.operation} (fail-closed I1)`);
    }
    if (precheckEgress) {
      const egressErr = this.checkEgress(
        normalized.classification!,
        evalr.capability,
        normalized.destination,
        normalized.resource,
        normalized.operation,
      );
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
        const tenantMode = cap.constraints?.tenant_mode ?? 'enforce';
        const tenantField = tenantMode === 'none' ? undefined : (cap.constraints?.tenant_field ?? cap.constraints?.where_tenant_field ?? 'tenant');
        const r = narrowSelect(normalized.sql, {
          allowed_fields: cap.constraints?.allowed_fields ?? [],
          allowed_filter_fields: cap.constraints?.allowed_filter_fields,
          denied_fields: cap.constraints?.denied_fields,
          allowed_tables: cap.constraints?.allowed_tables,
          max_rows: cap.constraints?.max_rows ?? 25,
          tenant_field: tenantField || undefined,
          tenant_value: tenantField ? id.tenant : undefined,
        });
        effectiveSql = r.effective_sql;
        removedSqlFields = r.removed_fields;
      }
    } catch (e) {
      go('TRANSFORMATION_ERROR');
      throw e;
    }
    go('TRANSFORMED');

    // Consume single-use approval nonce only after authorization, egress precheck, and SQL transformation succeed.
    if (pendingApproval) {
      const nowMs = Date.now();
      for (const [id, exp] of this.consumedApprovals) {
        if (exp > 0 && nowMs > exp) {
          this.consumedApprovals.delete(id);
        }
      }
      if (!this.consumedApprovals.has(pendingApproval.id) && this.consumedApprovals.size >= 10_000) {
        throw Errors.auth('DENY: consumed approval nonce cache saturated by unexpired tokens (fail-closed I5)');
      }
      this.consumedApprovals.set(pendingApproval.id, pendingApproval.expiresAtMs);
      this.opts.store?.markApprovalConsumed(pendingApproval.id, pendingApproval.expiresAtMs);
      audit('approval', { approval_id: pendingApproval.id, approver: pendingApproval.approver });
    }

    // Pre-execution Effect Ledger reservation & replay binding (prevents double side effects)
    const effectType = evalr.capability.effects?.type ?? 'READ';
    const isWrite = effectType !== 'READ' && effectType !== 'OBSERVE';
    let reservedEffect: EffectRecord | undefined;
    let replayedEffect: EffectRecord | undefined;

    if (isWrite) {
      const effKey = normalized.idempotency_key ?? `${normalized.action_id}`;
      const fingerprint = hashOf({
        principal: id.agent,
        tenant: id.tenant,
        purpose: normalized.purpose ?? null,
        resource: normalized.resource,
        operation: normalized.operation,
        destination: normalized.destination ?? null,
        classification: normalized.classification ?? null,
        sql: effectiveSql ?? normalized.sql ?? null,
        args: normalized.args ?? null,
      });
      try {
        const rec = this.ledger.authorize(effKey, fingerprint);
        if (rec.stage === 'COMMITTED') {
          audit('effect', { event: 'effect-replay-bound', effect_id: rec.effect_id, idempotency_key: effKey });
          replayedEffect = rec;
        } else if (rec.stage !== 'AUTHORIZED') {
          // Do NOT mutate an active RESERVED record held by a concurrent in-flight caller
          throw Errors.effect(`uncertain or in-flight effect state for idempotency_key '${effKey}' (stage=${rec.stage}); recovery required`);
        } else {
          this.ledger.reserve(rec);
          reservedEffect = rec;
        }
      } catch (e) {
        go('EFFECT_COMMIT_ERROR');
        audit('denial', { decision: 'EFFECT_COMMIT_ERROR', reason: (e as Error).message });
        throw e;
      }
    }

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
      isWrite,
      reservedEffect,
      replayedEffect,
      approvalId,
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
    outputHashPayload?: unknown,
  ): { state: ActionState; filtered: Record<string, unknown>[]; removedResponseFields: string[]; receipt: Receipt; replayed: boolean; cachedOutputOmitted?: boolean } {
    const { normalized, capability, decision, policyHash: hash, effectiveSql, approvalId, go, audit } = prep;

    if (prep.replayedEffect) {
      const cached = prep.replayedEffect.cached_output;
      const omitted = prep.replayedEffect.cached_output_omitted === true;
      go('OBSERVED');
      // Re-apply current release rules (field filtering/masking + egress) to cached results without re-executing handler.
      const allowedFields = capability.constraints?.allowed_fields;
      const maskFields = capability.constraints?.mask_fields;
      const isPlainObj = (v: unknown): v is Record<string, unknown> => {
        if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
        const p = Object.getPrototypeOf(v);
        return p === Object.prototype || p === null;
      };
      let baseRows = cached?.filtered_rows ?? [];
      if (baseRows.length === 0 && cached?.raw !== undefined && (allowedFields !== undefined || (maskFields && maskFields.length > 0))) {
        if (Array.isArray(cached.raw) && cached.raw.every(isPlainObj)) {
          baseRows = cached.raw;
        } else if (isPlainObj(cached.raw)) {
          baseRows = [cached.raw];
        }
      }
      let filtered: Record<string, unknown>[];
      let removedResponseFields: string[];
      if (allowedFields === undefined && maskFields && maskFields.length > 0) {
        filtered = baseRows.map((row) => maskJsonFields(row, maskFields) as Record<string, unknown>);
        removedResponseFields = cached?.removed_response_fields ?? [];
      } else if (allowedFields !== undefined) {
        const res = filterRows(baseRows, allowedFields, maskFields ? { mask_fields: maskFields } : undefined);
        filtered = res.filtered;
        removedResponseFields = [...new Set([...(cached?.removed_response_fields ?? []), ...res.removed])];
      } else {
        filtered = baseRows;
        removedResponseFields = cached?.removed_response_fields ?? [];
      }
      const egressErr = this.checkEgress(
        normalized.classification!,
        capability,
        normalized.destination,
        normalized.resource,
        normalized.operation,
      );
      if (egressErr) {
        go('RESPONSE_POLICY_ERROR');
        throw Errors.dataPolicy(egressErr);
      }
      go('FILTERED');
      go('COMMITTING');
      go('COMMITTED');
      if (this.opts.store) {
        const liveHead = this.opts.store.getChainHead();
        this.sequence = liveHead.sequence;
        this.lastReceiptHash = liveHead.lastReceiptHash;
      }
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
        output_hash: hashValue(omitted ? { cached_output_omitted: true } : (cached?.raw !== undefined && filtered.length === 0 ? cached.raw : filtered)),
        decision: decision as Receipt['decision'],
        effect_status: 'COMMITTED',
        timestamp: nowIso,
        expires_at: defaultExpiry(nowIso, 24),
        runtime_identity: this.opts.runtimeIdentity ?? 'boundary-v1',
        kid: this.opts.kid ?? 'boundary-k1',
        ...(approvalId ? { approval_id: approvalId } : {}),
        sequence: this.sequence,
        prev_receipt_hash: this.lastReceiptHash,
      };
      let receipt: Receipt;
      try {
        const signature = signReceipt(unsigned, this.opts.privateKeyPem);
        receipt = { ...unsigned, signature };
      } catch {
        go('RECEIPT_ERROR');
        throw Errors.receipt('receipt signing failed');
      }
      this.sequence++;
      this.lastReceiptHash = hashValue(receipt);
      this.opts.store?.setChainHead({ sequence: this.sequence, lastReceiptHash: this.lastReceiptHash });
      go('RECEIPTED');
      audit('receipt', { decision, effect_status: 'COMMITTED', sequence: receipt.sequence, replayed: true, ...(omitted ? { cached_output_omitted: true } : {}) });
      return { state: prep.state, filtered, removedResponseFields, receipt, replayed: true, ...(omitted ? { cachedOutputOmitted: true } : {}) };
    }

    // OBSERVED (F04): session label = max(request label, row labels).
    const session = new FlowSession(normalized.action_id || randomUUID());
    session.ingest(normalized.classification!, normalized.resource);
    for (const rl of rowLabels) {
      if (!isClassification(rl)) {
        if (prep.reservedEffect) {
          this.ledger.markUncertain(prep.reservedEffect, `unknown row classification ${String(rl)}`);
          this.snapshotEffects(normalized.action_id);
        }
        go('RESPONSE_POLICY_ERROR');
        throw Errors.dataPolicy(`unknown row classification ${String(rl)}`);
      }
      session.ingest(rl, `${normalized.resource}:row`);
    }
    go('OBSERVED');

    // FILTERED (response filtering + egress check, U3 deny-by-default)
    const allowedFields = capability.constraints?.allowed_fields;
    const maskFields = capability.constraints?.mask_fields;
    let filtered: Record<string, unknown>[];
    let removedResponseFields: string[];
    if (allowedFields === undefined && maskFields && maskFields.length > 0) {
      filtered = backendRows.map((row) => maskJsonFields(row, maskFields) as Record<string, unknown>);
      removedResponseFields = [];
    } else {
      const res = filterRows(
        backendRows,
        allowedFields ?? [],
        maskFields ? { mask_fields: maskFields } : undefined,
      );
      filtered = res.filtered;
      removedResponseFields = res.removed;
    }
    const egressErr = this.checkEgress(
      session.current(),
      capability,
      normalized.destination,
      normalized.resource,
      normalized.operation,
    );
    if (egressErr) {
      if (prep.reservedEffect) {
        this.ledger.markUncertain(prep.reservedEffect, egressErr);
        this.snapshotEffects(normalized.action_id);
      }
      go('RESPONSE_POLICY_ERROR');
      throw Errors.dataPolicy(egressErr);
    }
    go('FILTERED');

    // COMMITTING (effect lifecycle for WRITE-like ops)
    let effectStatus = 'NO_EFFECT';
    if (prep.isWrite && prep.reservedEffect) {
      go('COMMITTING');
      const rec = prep.reservedEffect;
      this.ledger.executed(rec, `backend:${normalized.operation}`);
      this.ledger.verify(rec, true);
      this.ledger.commit(rec, {
        filtered_rows: filtered,
        removed_response_fields: removedResponseFields,
        ...(rawOutput !== undefined ? { raw: rawOutput } : {}),
      });
      this.snapshotEffects(normalized.action_id);
      effectStatus = 'COMMITTED';
      go('COMMITTED');
    } else {
      go('COMMITTING');
      go('COMMITTED');
      effectStatus = 'READ_COMMITTED';
    }

    // RECEIPTED
    if (this.opts.store) {
      const liveHead = this.opts.store.getChainHead();
      this.sequence = liveHead.sequence;
      this.lastReceiptHash = liveHead.lastReceiptHash;
    }
    const nowIso = new Date().toISOString();
    const hashTarget =
      outputHashPayload !== undefined
        ? outputHashPayload
        : (rawOutput !== undefined && backendRows.length === 0 ? rawOutput : filtered);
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
      output_hash: hashValue(hashTarget),
      decision: decision as Receipt['decision'],
      effect_status: effectStatus,
      timestamp: nowIso,
      expires_at: defaultExpiry(nowIso, 24),
      runtime_identity: this.opts.runtimeIdentity ?? 'boundary-v1',
      kid: this.opts.kid ?? 'boundary-k1',
      ...(approvalId ? { approval_id: approvalId } : {}),
      sequence: this.sequence,
      prev_receipt_hash: this.lastReceiptHash,
    };
    let receipt: Receipt;
    try {
      const signature = signReceipt(unsigned, this.opts.privateKeyPem);
      receipt = { ...unsigned, signature };
    } catch {
      go('RECEIPT_ERROR');
      throw Errors.receipt('receipt signing failed');
    }
    this.sequence++;
    this.lastReceiptHash = hashValue(receipt);
    this.opts.store?.setChainHead({ sequence: this.sequence, lastReceiptHash: this.lastReceiptHash });
    go('RECEIPTED');
    audit('receipt', { decision, effect_status: effectStatus, sequence: receipt.sequence });

    return { state: prep.state, filtered, removedResponseFields, receipt, replayed: false };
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
      replayed: done.replayed,
      ...(done.cachedOutputOmitted ? { cached_output_omitted: true } : {}),
    };
  }

  /**
   * Async live execution: enforces identity, policy, egress allowlists, SQL narrowing,
   * and pre-execution effect reservation BEFORE calling `executor`, then filters
   * returned data and signs an Ed25519 receipt.
   */
  async executeLive<T = unknown>(
    req: AgentRequest,
    executor: (ctx: LiveExecutorContext) => Promise<LiveExecutorOutput<T>> | LiveExecutorOutput<T>,
  ): Promise<LiveEngineResult<T>> {
    const prep = this.prepareExecution(req, true);
    prep.go('EXECUTING');

    if (prep.replayedEffect) {
      const cached = prep.replayedEffect.cached_output;
      const done = this.observeFilterCommitReceipt(prep, cached?.filtered_rows ?? [], [], cached?.raw);
      return {
        state: done.state,
        decision: prep.decision,
        capability: prep.capability,
        effective_sql: prep.effectiveSql,
        filtered_rows: done.filtered,
        raw: cached?.raw as T | undefined,
        removed_sql_fields: prep.removedSqlFields,
        removed_response_fields: done.removedResponseFields,
        receipt: done.receipt,
        trace: prep.trace,
        reason: `${prep.reason}; replayed=true; removed_fields=[${prep.removedSqlFields.join(',')}]`,
        replayed: true,
        ...(done.cachedOutputOmitted ? { cached_output_omitted: true } : {}),
      };
    }

    let execOut: LiveExecutorOutput<T>;
    try {
      execOut = await executor({
        request: prep.normalized,
        capability: prep.capability,
        effectiveSql: prep.effectiveSql,
        removedSqlFields: prep.removedSqlFields,
      });
    } catch (e) {
      if (prep.reservedEffect) {
        this.ledger.markUncertain(prep.reservedEffect, (e as Error).message);
        this.snapshotEffects(prep.normalized.action_id);
      }
      prep.go('EXECUTION_ERROR');
      prep.audit('denial', { decision: 'EXECUTION_ERROR', reason: (e as Error).message });
      throw e;
    }

    const rows = execOut.rows ?? [];
    const rowLabels = execOut.rowLabels ?? [];
    const done = this.observeFilterCommitReceipt(prep, rows, rowLabels, execOut.raw, execOut.outputHashPayload);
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
      replayed: false,
    };
  }
}
