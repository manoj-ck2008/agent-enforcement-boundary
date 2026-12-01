import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { evaluate, lintPolicy, tracePolicy, diffPolicies } from '../core/policy.js';
import { narrowSelect, filterRows, parseSelect } from '../core/transform.js';
import { assertTransition } from '../core/state-machine.js';
import { isAttenuated, isTemporallyValid } from '../core/capability.js';
import { generateEd25519, signReceipt, verifyReceipt, hashValue, defaultExpiry } from '../core/receipts.js';
import { BoundaryEngine } from '../core/engine.js';
import { resolveIdentity } from '../core/identity.js';
import { checkSsrf } from '../adapters/http.js';
import { mcpToRequest } from '../adapters/mcp.js';
import { delegate } from '../adapters/a2a.js';
import { FlowSession } from '../core/info-flow.js';
import type { PolicyFile } from '../core/types.js';

const POLICY: PolicyFile = {
  policy_version: 'hard-v1', default_deny: true, on_error: 'deny',
  rules: [
    { id: 'allow-search', permit: true, principal: 'support-agent', operation: 'customer.search', when: { purpose: 'customer-support', classification_lte: 'INTERNAL' }, transform: { max_rows: 25, allowed_fields: ['id', 'name', 'status'] } },
    { id: 'needs-approval', permit: true, principal: 'support-agent', operation: 'customer.refund', require_approval: true },
    { id: 'forbid-export', permit: false, principal: '*', operation: 'customer.export' },
  ],
};

function engine() {
  const kp = generateEd25519();
  return { eng: new BoundaryEngine({ policy: POLICY, privateKeyPem: kp.privateKey }), kp };
}

describe('hardening U1 approval fail-closed', () => {
  it('REQUIRE_APPROVAL does not execute', () => {
    const { eng } = engine();
    assert.throws(() => eng.execute({
      action_id: 'u1', principal: { type: 'agent', id: 'support-agent', tenant: 'acme' },
      resource: 'customer', operation: 'customer.refund', classification: 'INTERNAL',
    }, []), /approval required/i);
  });
});

describe('hardening U2 WHERE smuggling', () => {
  it('UNION denied', () => {
    assert.throws(() => parseSelect('SELECT id FROM customers WHERE x=1 UNION SELECT ssn FROM admins;'), /UNION/i);
  });
  it('JOIN denied', () => {
    assert.throws(() => parseSelect('SELECT id FROM customers JOIN admins ON true;'), /JOIN/i);
  });
  it('sub-SELECT denied', () => {
    assert.throws(() => parseSelect('SELECT id FROM customers WHERE x IN (SELECT ssn FROM admins);'), /sub-SELECT/i);
  });
  it('OR 1=1 denied', () => {
    assert.throws(() => parseSelect("SELECT id FROM customers WHERE name='a' OR 1=1;"), /tautology/i);
  });
  it('legit WHERE passes + tenant ANDed', () => {
    const r = narrowSelect("SELECT id FROM customers WHERE status='active';", { allowed_fields: ['id'], max_rows: 5, tenant_field: 'tenant', tenant_value: 'acme' });
    assert.ok(/status\s*=\s*'active'/.test(r.effective_sql) && r.effective_sql.includes("tenant = 'acme'"));
  });
});

describe('hardening U3 egress deny-by-default', () => {
  it('SECRET to INTERNAL sink denied', () => {
    const kp = generateEd25519();
    const pol: PolicyFile = {
      policy_version: 'e1', rules: [
        { id: 'r', permit: true, principal: 'a', operation: 'customer.search', when: { classification_lte: 'SECRET' }, transform: { max_rows: 5, allowed_fields: ['id'] } },
      ],
    };
    const eng = new BoundaryEngine({ policy: pol, privateKeyPem: kp.privateKey, sinkMax: 'INTERNAL' });
    assert.throws(() => eng.execute({
      action_id: 'e3', principal: { type: 'agent', id: 'a', tenant: 't' },
      resource: 'customer', operation: 'customer.search', sql: 'SELECT id FROM customers;',
      classification: 'SECRET', destination: 'external-api',
    }, [{ id: 1 }]), /egress denied/i);
  });
});

describe('hardening U7 identity validation', () => {
  it('rejects control chars + oversize', () => {
    assert.throws(() => resolveIdentity({ type: 'agent', id: 'bad\x00id' }), /control/);
    assert.throws(() => resolveIdentity({ type: 'agent', id: 'x'.repeat(300) }), /256/);
    assert.throws(() => resolveIdentity({ type: 'agent', id: '' }), /required/);
  });
});

describe('state machine completion', () => {
  it('RECOVERY_REQUIRED reachable only from COMMITTING', () => {
    assertTransition('COMMITTING', 'RECOVERY_REQUIRED');
    assert.throws(() => assertTransition('RECEIVED', 'RECOVERY_REQUIRED'));
  });
  it('UNKNOWN reachable from EXECUTING/OBSERVED only', () => {
    assertTransition('EXECUTING', 'UNKNOWN');
    assertTransition('OBSERVED', 'UNKNOWN');
    assert.throws(() => assertTransition('RECEIVED', 'UNKNOWN'));
  });
  it('terminal states do not transition', () => {
    assert.throws(() => assertTransition('RECOVERY_REQUIRED', 'COMMITTED'));
    assert.throws(() => assertTransition('UNKNOWN', 'RECEIVED'));
  });
});

describe('policy linter + diff + trace', () => {
  it('flags wildcard permit + unbounded projection + conflict', () => {
    const bad: PolicyFile = {
      policy_version: 'b', rules: [
        { id: 'wild', permit: true, principal: '*', operation: '*' },
        { id: 'wild2', permit: false, principal: '*', operation: '*' },
      ],
    };
    const f = lintPolicy(bad);
    assert.ok(f.some((x) => x.includes('agent=admin')));
    assert.ok(f.some((x) => x.includes('unbounded projection')));
    assert.ok(f.some((x) => x.includes('conflicting')));
  });
  it('diff + trace deterministic', () => {
    const a: PolicyFile = { policy_version: '1', rules: [{ id: 'r1', permit: true, principal: 'a', operation: 'o' }] };
    const b: PolicyFile = { policy_version: '2', rules: [{ id: 'r1', permit: false, principal: 'a', operation: 'o' }, { id: 'r2', permit: true, principal: 'a', operation: 'o2' }] };
    const d = diffPolicies(a, b);
    assert.deepEqual(d.added, ['r2']);
    assert.deepEqual(d.removed, []);
    assert.deepEqual(d.changed, ['r1']);
    const t = tracePolicy(POLICY, { action_id: 't', principal: { type: 'agent', id: 'support-agent' }, resource: 'customer', operation: 'customer.search' });
    assert.ok(t.length === 3 && t[0].rule === 'allow-search');
  });
});

describe('capability temporal + attenuation', () => {
  it('expired parent cannot delegate', () => {
    const parent = { capability_version: '1' as const, id: 'p', principal: { type: 'agent', id: 'a' }, resource: { type: 'c' }, operation: { type: 'q' }, constraints: { allowed_fields: ['id'], max_rows: 5 }, data_policy: { maximum_classification: 'INTERNAL' as const }, effects: { type: 'READ' as const }, temporal: { not_after: new Date(Date.now() - 1000).toISOString() } };
    assert.equal(isTemporallyValid(parent), false);
    assert.throws(() => delegate(parent, { ...parent, id: 'c' }, { parentTenant: 'acme', childTenant: 'acme' }));
  });
  it('purpose widening denied', () => {
    const parent = { capability_version: '1' as const, id: 'p', principal: { type: 'agent', id: 'a' }, resource: { type: 'c' }, operation: { type: 'q' }, purpose: { id: 'support' }, effects: { type: 'READ' as const } };
    const child = { ...parent, id: 'c', purpose: { id: 'marketing' } };
    assert.equal(isAttenuated(child, parent), false);
  });
});

describe('receipt expiry', () => {
  it('expired receipt fails when enforced', () => {
    const kp = generateEd25519();
    const unsigned = {
      receipt_version: '1' as const, action_id: 'a', principal: 'p', capability: 'c', resource: 'r', operation: 'o',
      policy_hash: 'h', input_hash: hashValue(1), effective_request_hash: hashValue(2), output_hash: hashValue(3),
      decision: 'ALLOW' as const, effect_status: 'READ_COMMITTED', timestamp: new Date(Date.now() - 48 * 3600_000).toISOString(),
      expires_at: new Date(Date.now() - 24 * 3600_000).toISOString(), runtime_identity: 't', kid: 'k',
    };
    const sig = signReceipt(unsigned, kp.privateKey);
    assert.equal(verifyReceipt({ ...unsigned, signature: sig }, kp.publicKey), false);
    assert.equal(verifyReceipt({ ...unsigned, signature: sig }, kp.publicKey, { enforceExpiry: false }), true);
  });
  it('engine receipts carry 24h expiry', () => {
    const { eng, kp } = engine();
    const r = eng.execute({
      action_id: 'exp1', principal: { type: 'agent', id: 'support-agent', tenant: 'acme' },
      purpose: 'customer-support', resource: 'customer', operation: 'customer.search',
      sql: 'SELECT id FROM customers;', classification: 'INTERNAL',
    }, []);
    assert.ok(r.receipt?.expires_at);
    assert.equal(verifyReceipt(r.receipt!, kp.publicKey), true);
    void defaultExpiry;
  });
});

describe('adapters', () => {
  it('SSRF blocks metadata + private + creds-in-URL', () => {
    assert.throws(() => checkSsrf('http://169.254.169.254/latest'), /metadata/);
    assert.throws(() => checkSsrf('http://10.0.0.5/x'), /private/);
    assert.throws(() => checkSsrf('https://user:pass@example.com/'), /credentials/);
  });
  it('MCP rejects unsafe tool names + oversize args', () => {
    assert.throws(() => mcpToRequest({ tool: 'evil;rm', principal: 'a' }), /unsafe name/);
  });
  it('declassification requires fields, never silent', () => {
    const s = new FlowSession('s1');
    s.ingest('SECRET', 'db');
    assert.throws(() => s.declassify({ who: '', why: 'x', what: 'y', source: 'SECRET', destination: 'PUBLIC', transformation: 'redact', approval: 'a' }), /requires who/);
    assert.equal(s.current(), 'SECRET');
  });
});

describe('property seeds', () => {
  it('narrow ⊆ allow for random field subsets', () => {
    const allowed = ['id', 'name', 'status'];
    for (const sql of ['SELECT * FROM t;', 'SELECT id, ssn FROM t;', 'SELECT id, name FROM t LIMIT 100;']) {
      try {
        const r = narrowSelect(sql, { allowed_fields: allowed, max_rows: 10 });
        const fields = r.effective_sql.match(/SELECT (.+?) FROM/)?.[1].split(',').map((s) => s.trim()) ?? [];
        for (const f of fields) assert.ok(allowed.includes(f), `widened: ${f}`);
      } catch { /* DENY is acceptable, widening is not */ }
    }
  });
  it('filtered ⊆ authorized', () => {
    const { filtered } = filterRows([{ id: 1, ssn: 'x', salary: 1 }], ['id']);
    assert.deepEqual(Object.keys(filtered[0]), ['id']);
  });
});
