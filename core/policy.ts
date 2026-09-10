import { createHash } from 'node:crypto';
import type { AgentRequest, Capability, Decision, EffectType, Evaluation, PolicyFile, PolicyRule } from './types.js';
import { canonicalize, sha256Hex } from './capability.js';
import { lte } from './classification.js';

export function policyHash(p: PolicyFile): string {
  return sha256Hex(canonicalize(p));
}

function ruleMatches(rule: PolicyRule, req: AgentRequest): boolean {
  if (rule.principal && rule.principal !== '*' && rule.principal !== req.principal.id) return false;
  if (rule.operation && rule.operation !== '*' && rule.operation !== req.operation) return false;
  if (rule.when?.purpose && rule.when.purpose !== req.purpose) return false;
  if (rule.when?.classification_lte && req.classification) {
    if (!lte(req.classification, rule.when.classification_lte)) return false;
  }
  return true;
}

/** F27: explicit effect declaration wins; substring heuristic is fallback only (linted). */
export function inferEffectType(operation: string, explicit?: EffectType): EffectType {
  if (explicit) return explicit;
  const o = operation.toLowerCase();
  if (o.includes('delete') || o.includes('write') || o.includes('send') || o.includes('pay') || o.includes('deploy') || o.includes('mutate') || o.includes('execute')) return 'WRITE';
  return 'READ';
}

function buildCapability(rule: PolicyRule, req: AgentRequest, hash: string): Capability {
  return {
    capability_version: '1',
    id: `${req.operation}`,
    principal: { type: req.principal.type, id: req.principal.id },
    purpose: req.purpose ? { id: req.purpose } : undefined,
    resource: { type: req.resource, scope: { tenant: req.principal.tenant ?? 'authorized' } },
    operation: { type: req.operation },
    constraints: {
      max_rows: rule.transform?.max_rows,
      allowed_fields: rule.transform?.allowed_fields,
    },
    data_policy: { maximum_classification: rule.when?.classification_lte ?? 'INTERNAL' },
    egress: { allowed_destinations: rule.egress?.allowed_destinations ? [...rule.egress.allowed_destinations] : undefined },
    effects: { type: inferEffectType(req.operation, rule.effects) },
    approval: { required: rule.require_approval ?? false },
    policy_version: hash,
    evidence: { receipt: 'required' },
  };
}

/** Deterministic evaluation: forbid-wins, default-deny (I1, I8). */
export function evaluate(policy: PolicyFile, req: AgentRequest): Evaluation {
  const hash = policyHash(policy);
  const matched: string[] = [];
  const unmatched: string[] = [];
  let permitRule: PolicyRule | null = null;
  try {
    for (const r of policy.rules) {
      if (ruleMatches(r, req)) {
        matched.push(r.id);
        if (!r.permit) {
          return {
            decision: 'DENY', matched, unmatched,
            capability: null, transformations: {}, approval_required: false,
            side_effects: null, reason: `forbid rule ${r.id} matched (forbid-wins)`,
          };
        }
        permitRule ??= r;
      } else unmatched.push(r.id);
    }
    if (!permitRule) {
      return {
        decision: 'DENY', matched, unmatched,
        capability: null, transformations: {}, approval_required: false,
        side_effects: null, reason: 'default-deny: no permit rule matched (I1)',
      };
    }
    const cap = buildCapability(permitRule, req, hash);
    const needsApproval = permitRule.require_approval === true;
    let decision: Decision = 'ALLOW';
    if (needsApproval) decision = 'REQUIRE_APPROVAL';
    else if (permitRule.transform) decision = 'TRANSFORM';
    return {
      decision, matched, unmatched, capability: cap,
      transformations: permitRule.transform ?? {}, approval_required: needsApproval,
      side_effects: cap.effects?.type ?? null, reason: `permit rule ${permitRule.id} matched`,
    };
  } catch (e) {
    if ((policy.on_error ?? 'deny') === 'allow') {
      return {
        decision: 'ALLOW', matched, unmatched, capability: null, transformations: {},
        approval_required: false, side_effects: null, reason: `policy engine error fail-open (explicit): ${String(e)}`,
      };
    }
    return {
      decision: 'DENY', matched, unmatched, capability: null, transformations: {},
      approval_required: false, side_effects: null, reason: `policy engine error fail-closed (I8): ${String(e)}`,
    };
  }
}

export function validatePolicy(p: PolicyFile): string[] {
  const errs: string[] = [];
  if (!p || typeof p !== 'object' || Array.isArray(p)) return ['policy MUST be an object'];
  if (!p.policy_version) errs.push('policy_version is required');
  if (!Array.isArray(p.rules) || p.rules.length === 0) errs.push('at least one rule is required');
  const ids = new Set<string>();
  const EFFECTS = ['READ', 'OBSERVE', 'TRANSFORM', 'WRITE', 'SEND', 'DELETE', 'EXECUTE', 'DEPLOY', 'PAY', 'MUTATE'];
  for (const r of p.rules ?? []) {
    if (!r || typeof r !== 'object') { errs.push('rule MUST be an object'); continue; }
    if (!r.id || typeof r.id !== 'string') errs.push('rule.id is required (non-empty string)');
    if (ids.has(r.id)) errs.push(`duplicate rule id ${r.id}`);
    ids.add(r.id);
    if (typeof r.permit !== 'boolean') errs.push(`rule ${r.id}: permit MUST be boolean`);
    for (const f of ['principal', 'operation'] as const) {
      if (r[f] !== undefined && (typeof r[f] !== 'string' || (r[f] as string).length === 0)) {
        errs.push(`rule ${r.id}: ${f} MUST be a non-empty string when present`);
      }
    }
    if (r.transform !== undefined) {
      const t = r.transform as Record<string, unknown>;
      if (t === null || typeof t !== 'object') errs.push(`rule ${r.id}: transform MUST be an object`);
      else {
        if (t.max_rows !== undefined && (!Number.isInteger(t.max_rows) || (t.max_rows as number) <= 0)) {
          errs.push(`rule ${r.id}: transform.max_rows MUST be a positive integer`);
        }
        if (t.allowed_fields !== undefined && (!Array.isArray(t.allowed_fields) || (t.allowed_fields as unknown[]).some((f) => typeof f !== 'string' || f.length === 0))) {
          errs.push(`rule ${r.id}: transform.allowed_fields MUST be non-empty strings`);
        }
      }
    }
    if (r.egress !== undefined) {
      const g = r.egress as Record<string, unknown>;
      if (g === null || typeof g !== 'object' || !Array.isArray(g.allowed_destinations) || (g.allowed_destinations as unknown[]).some((d) => typeof d !== 'string' || (d as string).length === 0)) {
        errs.push(`rule ${r.id}: egress.allowed_destinations MUST be non-empty strings`);
      }
    }
    if (r.effects !== undefined && !EFFECTS.includes(r.effects)) errs.push(`rule ${r.id}: effects MUST be one of ${EFFECTS.join('|')}`);
    if (r.require_approval !== undefined && typeof r.require_approval !== 'boolean') errs.push(`rule ${r.id}: require_approval MUST be boolean`);
  }
  return errs;
}

/** Linter: unreachable, overly broad, missing default-deny, wildcard abuse. */
export function lintPolicy(p: PolicyFile): string[] {
  const findings: string[] = [];
  if (p.on_error === 'allow') findings.push('HIGH: on_error=allow is fail-open; requires explicit justification');
  if (p.default_deny === false) findings.push('HIGH: default_deny=false weakens I1; requires explicit justification');
  let hasPermit = false;
  let hasForbid = false;
  for (const r of p.rules) {
    if (r.permit) hasPermit = true;
    else hasForbid = true;
    if (r.principal === '*' && r.operation === '*' && r.permit) {
      findings.push(`HIGH: rule ${r.id} is agent=admin style wildcard permit`);
    }
    if (r.permit && r.operation === '*' && !r.when?.purpose) {
      findings.push(`HIGH: rule ${r.id} permits all operations without purpose binding (unbounded scope)`);
    }
    if (r.permit && r.transform?.allowed_fields?.includes('*')) {
      findings.push(`HIGH: rule ${r.id} allows field wildcard '*' (privilege widening)`);
    }
    if (r.permit && (!r.transform?.allowed_fields || r.transform.allowed_fields.length === 0)) {
      findings.push(`WARN: rule ${r.id} permits without allowed_fields (unbounded projection; data monotonicity at risk)`);
    }
    if (r.permit && (r.transform?.max_rows ?? Infinity) > 1000) {
      findings.push(`WARN: rule ${r.id} allows max_rows > 1000 (egress amplification risk)`);
    }
    if (r.permit && r.when?.classification_lte === 'SECRET' && !r.require_approval) {
      findings.push(`WARN: rule ${r.id} exposes SECRET without approval (sink-constraint review required)`);
    }
    if (!r.permit && r.principal === '*' && r.operation === '*') {
      findings.push(`INFO: rule ${r.id} is global forbid (ok if intentional)`);
    }
    if (r.require_approval && !r.permit) {
      findings.push(`WARN: rule ${r.id} sets require_approval on a forbid rule (impossible condition / dead approval)`);
    }
    if (r.permit && !r.effects && r.operation && r.operation !== '*') {
      findings.push(`INFO: rule ${r.id} omits explicit effects; substring heuristic applies (declare effects: READ|WRITE|… to pin it)`);
    }
    if (r.transform && !r.permit) {
      findings.push(`INFO: rule ${r.id} declares transform on forbid (shadowed transform; check ordering)`);
    }
  }
  if (!hasPermit) findings.push('INFO: no permit rules; policy denies everything (ok for lockdown)');
  if (!hasForbid) findings.push('INFO: no forbid rules; consider explicit deny canaries (e.g. customer.export) for regression');
  // unreachable/shadowed: identical scope seen before
  const seen = new Set<string>();
  for (const r of p.rules) {
    const key = `${r.principal}|${r.operation}|${r.when?.purpose}|${r.permit}`;
    if (seen.has(key)) findings.push(`WARN: rule ${r.id} may be unreachable/shadowed (same scope seen before)`);
    seen.add(key);
  }
  // conflicting: same principal+operation both permit and forbid (forbid-wins, but flag for review)
  const scopes = new Map<string, { permit: string[]; forbid: string[] }>();
  for (const r of p.rules) {
    const key = `${r.principal}|${r.operation}`;
    const e = scopes.get(key) ?? { permit: [], forbid: [] };
    (r.permit ? e.permit : e.forbid).push(r.id);
    scopes.set(key, e);
  }
  for (const [scope, e] of scopes) {
    if (e.permit.length && e.forbid.length) {
      findings.push(`WARN: conflicting rules on ${scope}: permit[${e.permit.join(',')}] vs forbid[${e.forbid.join(',')}] (forbid-wins; verify intent)`);
    }
  }
  return findings;
}

export function explain(e: Evaluation, hash: string): string {
  return [
    `decision: ${e.decision}`,
    `policy: ${hash.slice(0, 12)}`,
    `matched: ${e.matched.join(', ') || '(none)'}`,
    `unmatched: ${e.unmatched.join(', ') || '(none)'}`,
    `transformations: ${JSON.stringify(e.transformations)}`,
    `approval_required: ${e.approval_required}`,
    `reason: ${e.reason}`,
  ].join('\n');
}

/** Deterministic policy trace: rule-by-rule evaluation for `trace-policy`. */
export function tracePolicy(policy: PolicyFile, req: AgentRequest): { rule: string; matched: boolean; effect: string }[] {
  return policy.rules.map((r) => {
    const matched = ruleMatches(r, req);
    return { rule: r.id, matched, effect: r.permit ? (r.require_approval ? 'REQUIRE_APPROVAL' : 'PERMIT') : 'FORBID' };
  });
}

/** Policy diff: added/removed/changed rules by id (for `policy diff`). */
export function diffPolicies(a: PolicyFile, b: PolicyFile): { added: string[]; removed: string[]; changed: string[] } {
  const am = new Map(a.rules.map((r) => [r.id, r]));
  const bm = new Map(b.rules.map((r) => [r.id, r]));
  const added = [...bm.keys()].filter((k) => !am.has(k));
  const removed = [...am.keys()].filter((k) => !bm.has(k));
  const changed = [...am.keys()].filter((k) => {
    if (!bm.has(k)) return false;
    return canonicalize(am.get(k)) !== canonicalize(bm.get(k));
  });
  return { added, removed, changed };
}

export function hashOf(v: unknown): string {
  return createHash('sha256').update(canonicalize(v), 'utf8').digest('hex');
}
