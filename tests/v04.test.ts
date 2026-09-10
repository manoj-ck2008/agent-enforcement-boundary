import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { isAttenuated } from '../core/capability.js';
import { resolveIdentity } from '../core/identity.js';
import { hasOrTautology } from '../core/transform.js';
import { assertTransition } from '../core/state-machine.js';
import { validatePolicy, inferEffectType } from '../core/policy.js';
import { generateEd25519, verifyReceipt, signReceipt, hashValue } from '../core/receipts.js';
import { BoundaryEngine } from '../core/engine.js';
import { checkSsrf, httpToRequest } from '../adapters/http.js';
import { mcpToRequest } from '../adapters/mcp.js';
import { delegate } from '../adapters/a2a.js';
import { pgNarrow } from '../adapters/postgres.js';
import { EffectLedger } from '../core/effects.js';
import type { PolicyFile } from '../core/types.js';

const P = { type: 'agent' as const, id: 'support-agent', tenant: 'acme' };
const BASE_POL: PolicyFile = {
  policy_version: 'v04', default_deny: true, on_error: 'deny',
  rules: [
    { id: 'search', permit: true, principal: 'support-agent', operation: 'customer.search', when: { purpose: 'customer-support', classification_lte: 'INTERNAL' }, transform: { max_rows: 5, allowed_fields: ['id', 'name'] } },
    { id: 'secret', permit: true, principal: 'support-agent', operation: 'customer.search', when: { purpose: 'classified-review', classification_lte: 'SECRET' }, transform: { max_rows: 5, allowed_fields: ['id', 'name'] } },
  ],
};
function eng(pol: PolicyFile = BASE_POL, extra: Record<string, unknown> = {}) {
  const kp = generateEd25519();
  return { eng: new BoundaryEngine({ policy: pol, privateKeyPem: kp.privateKey, ...extra }), kp };
}

describe('v0.4 attenuation closure (F01/F02)', () => {
  const parent = { capability_version: '1' as const, id: 'p', principal: { type: 'agent', id: 'a' }, resource: { type: 'customer', scope: { tenant: 'acme' } }, operation: { type: 'search' }, constraints: { allowed_fields: ['id'], max_rows: 5 }, data_policy: { maximum_classification: 'INTERNAL' as const }, effects: { type: 'READ' as const }, temporal: { not_before: '2026-01-01T00:00:00Z', not_after: '2026-12-31T00:00:00Z' }, rate: { max_per_minute: 10 } };
  it('unbounded child vs bounded parent is widening', () => {
    const { temporal: _t, ...rest } = parent;
    void _t;
    assert.equal(isAttenuated({ ...rest, id: 'c' }, parent), false);
  });
  it('bounded child inside window passes', () => {
    assert.equal(isAttenuated({ ...parent, id: 'c', temporal: { not_before: '2026-02-01T00:00:00Z', not_after: '2026-03-01T00:00:00Z' }, rate: { max_per_minute: 5 } }, parent), true);
  });
  it('resource/operation pivot denied', () => {
    assert.equal(isAttenuated({ ...parent, id: 'c', resource: { type: 'admin' } }, parent), false);
    assert.equal(isAttenuated({ ...parent, id: 'c', operation: { type: 'delete' } }, parent), false);
  });
  it('scope/rate widening denied', () => {
    assert.equal(isAttenuated({ ...parent, id: 'c', resource: { type: 'customer', scope: { tenant: 'evil' } } }, parent), false);
    assert.equal(isAttenuated({ ...parent, id: 'c', rate: { max_per_minute: 100 } }, parent), false);
  });
  it('human delegation chain preserved', () => {
    const id = resolveIdentity({ type: 'human', id: 'ada', delegated_from: ['root'] });
    assert.deepEqual(id.delegation_chain, ['root']);
  });
});

describe('v0.4 SSRF literals (F03)', () => {
  it('blocks loopback literal forms', () => {
    for (const u of ['http://localhost/x', 'http://LOCALHOST:8080/x', 'http://0.0.0.0/x', 'http://[::1]/x', 'http://2130706433/x', 'http://0177.0.0.1/x', 'http://0x7f.0.0.1/x', 'http://app.localhost/x']) {
      assert.throws(() => checkSsrf(u), /loopback|private|metadata/, u);
    }
  });
  it('allowPrivate threads through', () => {
    checkSsrf('http://10.0.0.5/x', true);
    assert.throws(() => httpToRequest({ method: 'GET', url: 'http://localhost/x', principal: 'a' }), /loopback/);
  });
  it('credential headers denied, not forwarded', () => {
    assert.throws(() => httpToRequest({ method: 'GET', url: 'https://example.com/x', principal: 'a', headers: { authorization: 'Bearer s' } }), /broker/);
    assert.throws(() => httpToRequest({ method: 'GET', url: 'https://example.com/x', principal: 'a', headers: { 'x-mcp-evil': '1' } }), /tool-injected/);
  });
});

describe('v0.4 classification integrity (F04/F10)', () => {
  it('SECRET rows declared INTERNAL are denied', () => {
    const { eng: e } = eng();
    assert.throws(() => e.execute({
      action_id: 'lbl', principal: P, purpose: 'customer-support', resource: 'customer',
      operation: 'customer.search', sql: 'SELECT id FROM customers;', classification: 'INTERNAL', destination: 'external-api',
    }, [{ id: 1 }], ['SECRET']), /egress denied/i);
  });
  it('unknown classification fails INVALID, not crash', () => {
    const { eng: e } = eng();
    assert.throws(() => e.execute({
      action_id: 'lbl2', principal: P, resource: 'customer', operation: 'customer.search', classification: 'EVIL' as never,
    }, []), /unknown classification/);
  });
  it('bad principal lands INVALID with PolicyError', () => {
    const { eng: e } = eng();
    try {
      e.execute({ action_id: 'lbl3', principal: { type: 'agent', id: '' }, resource: 'c', operation: 'o' }, []);
      assert.fail('must throw');
    } catch (err) {
      assert.equal((err as { code?: string }).code, 'PolicyError');
    }
  });
});

describe('v0.4 fail-closed policy (F05/F06/F27)', () => {
  it('on_error=allow executes nothing (null capability DENY)', () => {
    // rules:null makes evaluate() throw internally → catch → ALLOW + capability:null.
    const pol = { policy_version: 'fo', on_error: 'allow', rules: null } as unknown as PolicyFile;
    const { eng: e } = eng(pol);
    assert.throws(() => e.execute({ action_id: 'fo1', principal: { type: 'agent', id: 'a' }, resource: 'r', operation: 'o' }, []), /fail-closed I1/);
  });
  it('explicit egress allowlist narrows destinations', () => {
    const pol: PolicyFile = {
      policy_version: 'eg', rules: [
        { id: 's', permit: true, principal: 'a', operation: 'customer.search', transform: { max_rows: 5, allowed_fields: ['id'] }, egress: { allowed_destinations: ['support-ui'] } },
      ],
    };
    const { eng: e } = eng(pol);
    e.execute({ action_id: 'eg1', principal: { type: 'agent', id: 'a' }, resource: 'customer', operation: 'customer.search', sql: 'SELECT id FROM t;', classification: 'PUBLIC', destination: 'support-ui' }, []);
    assert.throws(() => e.execute({ action_id: 'eg2', principal: { type: 'agent', id: 'a' }, resource: 'customer', operation: 'customer.search', sql: 'SELECT id FROM t;', classification: 'PUBLIC', destination: 'evil.com' }, []), /not in capability destinations/);
  });
  it('explicit rule.effects wins over heuristic', () => {
    assert.equal(inferEffectType('sender.search'), 'WRITE'); // heuristic misfires (documents why explicit matters)
    assert.equal(inferEffectType('sender.search', 'READ'), 'READ');
    assert.equal(inferEffectType('anything', 'PAY'), 'PAY');
  });
  it('validatePolicy rejects malformed shapes', () => {
    assert.ok(validatePolicy({ policy_version: 'v', rules: [{ id: 'r', permit: true, transform: { max_rows: 0 } } as never] }).some((s) => s.includes('max_rows')));
    assert.ok(validatePolicy({ policy_version: 'v', rules: [{ id: 'r', permit: true, effects: 'NUKE' } as never] }).some((s) => s.includes('effects')));
    assert.ok(validatePolicy({ policy_version: 'v', rules: [{ id: 'r', permit: 'yes' } as never] }).some((s) => s.includes('boolean')));
    assert.ok(validatePolicy(null as never).some((s) => s.includes('object')));
  });
});

describe('v0.4 tautology generalization (F07)', () => {
  it('denies literal variants', () => {
    for (const w of ["name='a' OR 1=1", "name='a' OR 'x'='x'", 'name="a" OR 2=2', 'a=1 OR TRUE=TRUE', "x=1 OR '1' = '1'"]) {
      assert.equal(hasOrTautology(w), true, w);
    }
  });
  it('passes legitimate OR predicates', () => {
    assert.equal(hasOrTautology("status='a' OR status='b'"), false);
    assert.equal(hasOrTautology("status='active'"), false);
  });
});

describe('v0.4 state integrity (F08)', () => {
  it('CANCELLED only pre-commit', () => {
    assertTransition('EXECUTING', 'CANCELLED');
    assert.throws(() => assertTransition('COMMITTED', 'CANCELLED'));
    assert.throws(() => assertTransition('RECEIPTED', 'CANCELLED'));
  });
  it('RECEIVED→INVALID allowed', () => {
    assertTransition('RECEIVED', 'INVALID');
  });
});

describe('v0.4 adapter bounds (F11-F13, pg)', () => {
  it('MCP idempotency binds content, not length', () => {
    const a = mcpToRequest({ tool: 't', principal: 'p', args: { x: 'ab' } });
    const b = mcpToRequest({ tool: 't', principal: 'p', args: { x: 'cd' } });
    assert.notEqual(a.idempotency_key, b.idempotency_key);
  });
  it('MCP validates tenant/purpose', () => {
    assert.throws(() => mcpToRequest({ tool: 't', principal: 'p', tenant: "a'b" }), /tenant/);
    assert.throws(() => mcpToRequest({ tool: 't', principal: 'p', purpose: 'evil purpose!' }), /purpose/);
  });
  it('A2A requires tenants', () => {
    const parent = { capability_version: '1' as const, id: 'p', principal: { type: 'agent', id: 'a' }, resource: { type: 'c' }, operation: { type: 'q' }, effects: { type: 'READ' as const } };
    assert.throws(() => delegate(parent, { ...parent, id: 'c' }), /parentTenant/);
    assert.throws(() => delegate(parent, { ...parent, id: 'c' }, { parentTenant: 'a', childTenant: 'b' }), /cross-tenant/);
    assert.ok(delegate(parent, { ...parent, id: 'c' }, { parentTenant: 'a', childTenant: 'a' }));
  });
  it('pg adapter clamps options', () => {
    assert.throws(() => pgNarrow('SELECT id FROM t;', { allowed_fields: ['id'], max_rows: 1000000 }), /1\.\.1000/);
    assert.throws(() => pgNarrow('SELECT id FROM t;', { allowed_fields: [], max_rows: 5 }), /non-empty/);
  });
});

describe('v0.4 audit emission (F19) + recovery wiring (F22)', () => {
  it('every transition emits a transition audit event', () => {
    const lines: string[] = [];
    const orig = console.error;
    console.error = (...a: unknown[]) => { lines.push(String(a[0])); };
    try {
      const { eng: e } = eng();
      e.execute({ action_id: 'au1', principal: P, purpose: 'customer-support', resource: 'customer', operation: 'customer.search', sql: 'SELECT id FROM t;', classification: 'INTERNAL' }, []);
    } finally {
      console.error = orig;
    }
    const events = lines.filter((l) => l.includes('"event":"transition"') || l.includes('"event": "transition"'));
    assert.ok(events.length >= 10, `expected ≥10 transition events, got ${events.length}`);
    assert.ok(events.some((l) => l.includes('RECEIVED') && l.includes('IDENTIFIED')));
  });
  it('markUncertain blocks later commit', () => {
    const l = new EffectLedger();
    const r = l.authorize('mu1');
    l.reserve(r);
    l.markUncertain(r, 'provider timeout');
    assert.equal(r.stage, 'FAILED');
    assert.throws(() => l.commit(r), /VERIFIED/);
  });
});

describe('v0.4 receipt strictness (F20)', () => {
  it('missing expiry INVALID by default', () => {
    const kp = generateEd25519();
    const unsigned = {
      receipt_version: '1' as const, action_id: 'a', principal: 'p', capability: 'c', resource: 'r', operation: 'o',
      policy_hash: 'h', input_hash: hashValue(1), effective_request_hash: hashValue(2), output_hash: hashValue(3),
      decision: 'ALLOW' as const, effect_status: 'READ_COMMITTED', timestamp: new Date().toISOString(),
      runtime_identity: 't', kid: 'k',
    };
    const sig = signReceipt(unsigned, kp.privateKey);
    assert.equal(verifyReceipt({ ...unsigned, signature: sig }, kp.publicKey), false);
  });
});
