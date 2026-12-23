import { createHash } from 'node:crypto';
import type { AgentRequest, ArgPredicate, Capability, Decision, EffectType, Evaluation, PolicyFile, PolicyRule } from './types.js';
import { canonicalize, sha256Hex } from './capability.js';
import { isClassification, lte } from './classification.js';

export function policyHash(p: PolicyFile): string {
  return sha256Hex(canonicalize(p));
}

/** Linear two-pointer `*` wildcard matcher with zero backtracking (ReDoS-immune). */
export function matchGlob(pattern: string, value: string): boolean {
  if (pattern === '*') return true;
  if (!pattern.includes('*')) return pattern === value;
  let pi = 0;
  let vi = 0;
  let starIdx = -1;
  let matchIdx = 0;
  while (vi < value.length) {
    if (pi < pattern.length && pattern[pi] === value[vi]) {
      pi++;
      vi++;
    } else if (pi < pattern.length && pattern[pi] === '*') {
      starIdx = pi;
      matchIdx = vi;
      pi++;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx++;
      vi = matchIdx;
    } else {
      return false;
    }
  }
  while (pi < pattern.length && pattern[pi] === '*') {
    pi++;
  }
  return pi === pattern.length;
}

function getArgPath(args: Record<string, unknown> | undefined, path: string): unknown {
  if (!args) return undefined;
  let cur: unknown = args;
  for (const part of path.split('.')) {
    if (cur === null || typeof cur !== 'object' || Array.isArray(cur)) return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, part)) return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

function toComparableNumber(val: unknown, coerceNumericStrings: boolean): number | null {
  if (typeof val === 'number' && Number.isFinite(val)) return val;
  if (coerceNumericStrings && typeof val === 'string') {
    const trimmed = val.trim();
    if (/^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$/.test(trimmed)) {
      const n = Number(trimmed);
      return Number.isFinite(n) ? n : null;
    }
  }
  return null;
}

function matchArgPredicate(val: unknown, pred: ArgPredicate, isForbidRule: boolean): boolean {
  if (pred === null || typeof pred !== 'object' || Array.isArray(pred)) {
    return val === pred;
  }
  if (pred.eq !== undefined && val !== pred.eq) return false;
  if (pred.ne !== undefined && val === pred.ne) return false;
  if (pred.in !== undefined && !pred.in.includes(val)) return false;
  const num = toComparableNumber(val, isForbidRule);
  if (pred.gt !== undefined && (num === null || !(num > pred.gt))) return false;
  if (pred.gte !== undefined && (num === null || !(num >= pred.gte))) return false;
  if (pred.lt !== undefined && (num === null || !(num < pred.lt))) return false;
  if (pred.lte !== undefined && (num === null || !(num <= pred.lte))) return false;
  return true;
}

function ruleMatches(rule: PolicyRule, req: AgentRequest): boolean {
  if (rule.principal && !matchGlob(rule.principal, req.principal.id)) return false;
  if (rule.resource && !matchGlob(rule.resource, req.resource)) return false;
  if (rule.operation && !matchGlob(rule.operation, req.operation)) return false;
  if (rule.when?.purpose && rule.when.purpose !== req.purpose) return false;
  if (rule.when?.tenant && rule.when.tenant !== (req.principal.tenant ?? 'default')) return false;
  if (rule.when?.classification_lte) {
    if (!req.classification || !isClassification(req.classification)) return false;
    if (!lte(req.classification, rule.when.classification_lte)) return false;
  }
  if (rule.when?.args) {
    for (const [k, pred] of Object.entries(rule.when.args)) {
      if (!matchArgPredicate(getArgPath(req.args, k), pred, !rule.permit)) return false;
    }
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
      allowed_filter_fields: rule.transform?.allowed_filter_fields,
      denied_fields: rule.transform?.denied_fields,
      allowed_tables: rule.transform?.allowed_tables,
      tenant_field: rule.transform?.tenant_field,
      tenant_mode: rule.transform?.tenant_mode,
      mask_fields: rule.transform?.mask_fields,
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
  if (p.default_deny !== undefined && typeof p.default_deny !== 'boolean') {
    errs.push('default_deny MUST be boolean');
  }
  if (p.on_error !== undefined && p.on_error !== 'deny' && p.on_error !== 'allow') {
    errs.push('on_error MUST be deny|allow');
  }
  if (!Array.isArray(p.rules) || p.rules.length === 0) errs.push('at least one rule is required');
  const ids = new Set<string>();
  const EFFECTS = ['READ', 'OBSERVE', 'TRANSFORM', 'WRITE', 'SEND', 'DELETE', 'EXECUTE', 'DEPLOY', 'PAY', 'MUTATE'];
  const ALLOWED_PRED_KEYS = new Set(['eq', 'ne', 'gt', 'gte', 'lt', 'lte', 'in']);
  for (const r of p.rules ?? []) {
    if (!r || typeof r !== 'object') { errs.push('rule MUST be an object'); continue; }
    if (!r.id || typeof r.id !== 'string') errs.push('rule.id is required (non-empty string)');
    if (typeof r.id === 'string' && ids.has(r.id)) errs.push(`duplicate rule id ${r.id}`);
    if (typeof r.id === 'string') ids.add(r.id);
    if (typeof r.permit !== 'boolean') errs.push(`rule ${r.id}: permit MUST be boolean`);
    for (const f of ['principal', 'resource', 'operation'] as const) {
      if (r[f] !== undefined && (typeof r[f] !== 'string' || (r[f] as string).length === 0)) {
        errs.push(`rule ${r.id}: ${f} MUST be a non-empty string when present`);
      }
    }
    if (r.when !== undefined) {
      if (r.when === null || typeof r.when !== 'object' || Array.isArray(r.when)) {
        errs.push(`rule ${r.id}: when MUST be an object`);
      } else {
        if (r.when.purpose !== undefined && (typeof r.when.purpose !== 'string' || r.when.purpose.length === 0)) {
          errs.push(`rule ${r.id}: when.purpose MUST be a non-empty string`);
        }
        if (r.when.tenant !== undefined && (typeof r.when.tenant !== 'string' || r.when.tenant.length === 0)) {
          errs.push(`rule ${r.id}: when.tenant MUST be a non-empty string`);
        }
        if (r.when.classification_lte !== undefined && !isClassification(r.when.classification_lte)) {
          errs.push(`rule ${r.id}: when.classification_lte is invalid classification`);
        }
        if (r.when.args !== undefined) {
          if (r.when.args === null || typeof r.when.args !== 'object' || Array.isArray(r.when.args)) {
            errs.push(`rule ${r.id}: when.args MUST be an object`);
          } else {
            for (const [ak, av] of Object.entries(r.when.args)) {
              if (av !== null && typeof av === 'object' && !Array.isArray(av)) {
                for (const [pk, pv] of Object.entries(av as Record<string, unknown>)) {
                  if (!ALLOWED_PRED_KEYS.has(pk)) {
                    errs.push(`rule ${r.id}: when.args.${ak} has unknown operator '${pk}'`);
                  }
                  if ((pk === 'gt' || pk === 'gte' || pk === 'lt' || pk === 'lte') && (typeof pv !== 'number' || !Number.isFinite(pv))) {
                    errs.push(`rule ${r.id}: when.args.${ak}.${pk} MUST be a finite number`);
                  }
                  if (pk === 'in' && !Array.isArray(pv)) {
                    errs.push(`rule ${r.id}: when.args.${ak}.in MUST be an array`);
                  }
                }
              } else if (typeof av === 'number' && !Number.isFinite(av)) {
                errs.push(`rule ${r.id}: when.args.${ak} MUST be a finite number`);
              }
            }
          }
        }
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
        for (const listKey of ['allowed_filter_fields', 'denied_fields', 'allowed_tables', 'mask_fields'] as const) {
          if (t[listKey] !== undefined && (!Array.isArray(t[listKey]) || (t[listKey] as unknown[]).some((f) => typeof f !== 'string' || f.length === 0))) {
            errs.push(`rule ${r.id}: transform.${listKey} MUST be non-empty strings`);
          }
        }
        if (t.tenant_field !== undefined && typeof t.tenant_field !== 'string') {
          errs.push(`rule ${r.id}: transform.tenant_field MUST be a string`);
        }
        if (t.tenant_mode !== undefined && t.tenant_mode !== 'enforce' && t.tenant_mode !== 'none') {
          errs.push(`rule ${r.id}: transform.tenant_mode MUST be enforce|none`);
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
    if (r.permit && r.transform?.tenant_mode === 'none') {
      findings.push(`WARN: rule ${r.id} disables SQL tenant scoping (tenant_mode=none); verify cross-tenant isolation`);
    }
    if (r.permit && r.transform?.tenant_scope !== undefined) {
      findings.push(`INFO: rule ${r.id} sets unused transform.tenant_scope field`);
    }
    if (r.permit && r.operation?.startsWith('http.') && !r.egress?.allowed_destinations?.length) {
      findings.push(`WARN: rule ${r.id} permits ${r.operation} without egress.allowed_destinations (will fail closed at runtime)`);
    }
  }
  if (!hasPermit) findings.push('INFO: no permit rules; policy denies everything (ok for lockdown)');
  if (!hasForbid) findings.push('INFO: no forbid rules; consider explicit deny canaries (e.g. customer.export) for regression');
  // unreachable/shadowed: identical scope seen before
  const seen = new Set<string>();
  for (const r of p.rules) {
    const key = `${r.principal}|${r.resource}|${r.operation}|${r.when?.purpose}|${r.when?.tenant}|${canonicalize(r.when?.args ?? null)}|${r.permit}`;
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

export interface PolicyImpactItem {
  rule_id: string;
  change: 'added' | 'removed' | 'changed';
  severity: 'HIGH' | 'WARN' | 'INFO';
  summary: string;
}

/** Semantic blast-radius diff highlighting privilege widenings and weakened safeguards. */
export function diffPoliciesWithImpact(a: PolicyFile, b: PolicyFile): {
  added: string[];
  removed: string[];
  changed: string[];
  impact: PolicyImpactItem[];
} {
  const base = diffPolicies(a, b);
  const am = new Map(a.rules.map((r) => [r.id, r]));
  const bm = new Map(b.rules.map((r) => [r.id, r]));
  const impact: PolicyImpactItem[] = [];
  const classOrder = ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED', 'SECRET'];

  for (const id of base.added) {
    const r = bm.get(id)!;
    impact.push({
      rule_id: id,
      change: 'added',
      severity: r.permit ? 'WARN' : 'INFO',
      summary: r.permit ? `new permit rule for ${r.operation ?? '*'}` : `new forbid rule for ${r.operation ?? '*'}`,
    });
  }
  for (const id of base.removed) {
    const r = am.get(id)!;
    impact.push({
      rule_id: id,
      change: 'removed',
      severity: r.permit ? 'INFO' : 'HIGH',
      summary: r.permit ? `removed permit rule for ${r.operation ?? '*'}` : `removed forbid rule for ${r.operation ?? '*'}`,
    });
  }
  for (const id of base.changed) {
    const prev = am.get(id)!;
    const next = bm.get(id)!;
    if (!prev.permit && next.permit) {
      impact.push({ rule_id: id, change: 'changed', severity: 'HIGH', summary: 'flipped forbid to permit' });
    }
    if (prev.require_approval && !next.require_approval) {
      impact.push({ rule_id: id, change: 'changed', severity: 'HIGH', summary: 'removed require_approval gate' });
    }
    const pFields = new Set(prev.transform?.allowed_fields ?? []);
    const nFields = next.transform?.allowed_fields;
    if (prev.transform?.allowed_fields && !nFields) {
      impact.push({ rule_id: id, change: 'changed', severity: 'HIGH', summary: 'dropped allowed_fields projection (now unbounded)' });
    } else if (nFields && prev.transform?.allowed_fields) {
      const addedFields = nFields.filter((f) => !pFields.has(f));
      if (addedFields.length) {
        impact.push({ rule_id: id, change: 'changed', severity: 'WARN', summary: `widened allowed_fields: +[${addedFields.join(', ')}]` });
      }
    }
    if ((next.transform?.max_rows ?? Infinity) > (prev.transform?.max_rows ?? Infinity)) {
      impact.push({
        rule_id: id,
        change: 'changed',
        severity: 'WARN',
        summary: `increased max_rows: ${prev.transform?.max_rows ?? 'unbounded'} -> ${next.transform?.max_rows ?? 'unbounded'}`,
      });
    }
    if (prev.egress?.allowed_destinations && !next.egress?.allowed_destinations) {
      impact.push({ rule_id: id, change: 'changed', severity: 'HIGH', summary: 'dropped egress.allowed_destinations' });
    } else if (prev.egress?.allowed_destinations && next.egress?.allowed_destinations) {
      const pE = new Set(prev.egress.allowed_destinations);
      const addedE = next.egress.allowed_destinations.filter((d) => !pE.has(d));
      if (addedE.length) {
        impact.push({ rule_id: id, change: 'changed', severity: 'WARN', summary: `added egress destinations: +[${addedE.join(', ')}]` });
      }
    }
    const pRank = classOrder.indexOf(prev.when?.classification_lte ?? 'INTERNAL');
    const nRank = classOrder.indexOf(next.when?.classification_lte ?? 'INTERNAL');
    if (nRank > pRank) {
      impact.push({
        rule_id: id,
        change: 'changed',
        severity: 'HIGH',
        summary: `relaxed classification_lte: ${prev.when?.classification_lte ?? 'INTERNAL'} -> ${next.when?.classification_lte ?? 'INTERNAL'}`,
      });
    }
    if (prev.transform?.tenant_mode !== 'none' && next.transform?.tenant_mode === 'none') {
      impact.push({ rule_id: id, change: 'changed', severity: 'HIGH', summary: 'disabled tenant scoping (tenant_mode=none)' });
    }
  }
  return { ...base, impact };
}

export function hashOf(v: unknown): string {
  return createHash('sha256').update(canonicalize(v), 'utf8').digest('hex');
}
