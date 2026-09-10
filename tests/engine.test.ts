import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { evaluate } from '../core/policy.js';
import { narrowSelect, filterRows } from '../core/transform.js';
import { assertTransition } from '../core/state-machine.js';
import { isAttenuated } from '../core/capability.js';
import { generateEd25519, signReceipt, verifyReceipt, hashValue } from '../core/receipts.js';
import { BoundaryEngine } from '../core/engine.js';
import type { PolicyFile } from '../core/types.js';

const POLICY: PolicyFile = {
  policy_version: 't-v1', default_deny: true, on_error: 'deny',
  rules: [
    { id: 'allow-search', permit: true, principal: 'support-agent', operation: 'customer.search', when: { purpose: 'customer-support', classification_lte: 'INTERNAL' }, transform: { max_rows: 25, allowed_fields: ['id', 'name', 'status'] } },
    { id: 'forbid-export', permit: false, principal: '*', operation: 'customer.export' },
  ],
};

describe('invariants', () => {
  it('I1 default-deny: unknown capability denied', () => {
    const e = evaluate(POLICY, {
      action_id: 'a1', principal: { type: 'agent', id: 'unknown', tenant: 'acme' },
      resource: 'customer', operation: 'customer.search', classification: 'INTERNAL',
    });
    assert.equal(e.decision, 'DENY');
  });

  it('forbid-wins over permit', () => {
    const e = evaluate(POLICY, {
      action_id: 'a2', principal: { type: 'agent', id: 'support-agent', tenant: 'acme' },
      resource: 'customer', operation: 'customer.export', classification: 'INTERNAL',
    });
    assert.equal(e.decision, 'DENY');
  });

  it('I2 narrowing is non-expanding', () => {
    const r = narrowSelect('SELECT * FROM customers;', { allowed_fields: ['id', 'name', 'status'], max_rows: 25, tenant_field: 'tenant', tenant_value: 'acme' });
    assert.ok(r.effective_sql.includes('SELECT id, name, status'));
    assert.ok(r.effective_sql.includes("tenant = 'acme'"));
    assert.ok(r.effective_sql.includes('LIMIT 25'));
  });

  it('unsafe SQL is denied, not approximated', () => {
    assert.throws(() => narrowSelect('SELECT * FROM customers; DROP TABLE x;', { allowed_fields: ['id'], max_rows: 1 }));
  });

  it('filtered_output ⊆ authorized_output', () => {
    const { filtered } = filterRows([{ id: 1, ssn: 'x' }], ['id']);
    assert.deepEqual(filtered, [{ id: 1 }]);
  });

  it('I7 illegal transitions rejected', () => {
    assert.throws(() => assertTransition('DENIED', 'EXECUTING'));
    assert.throws(() => assertTransition('RECEIVED', 'COMMITTED'));
    assert.throws(() => assertTransition('EXECUTING', 'COMMITTED'));
  });

  it('I3 delegation attenuates', () => {
    const parent = { capability_version: '1' as const, id: 'p', principal: { type: 'agent', id: 'a' }, resource: { type: 'customer' }, operation: { type: 'q' }, constraints: { allowed_fields: ['id', 'name'], max_rows: 10 }, data_policy: { maximum_classification: 'INTERNAL' as const }, effects: { type: 'READ' as const } };
    const childOk = { ...parent, id: 'c', constraints: { allowed_fields: ['id'], max_rows: 5 } };
    const childBad = { ...parent, id: 'c2', constraints: { allowed_fields: ['id', 'ssn'], max_rows: 100 } };
    assert.equal(isAttenuated(childOk, parent), true);
    assert.equal(isAttenuated(childBad, parent), false);
  });

  it('I6 receipt integrity: forgery fails', () => {
    const kp = generateEd25519();
    const unsigned = {
      receipt_version: '1' as const, action_id: 'a', principal: 'support-agent', capability: 'customer.search',
      resource: 'customer', operation: 'customer.search', policy_hash: 'h', input_hash: hashValue({ x: 1 }),
      effective_request_hash: hashValue({ y: 2 }), output_hash: hashValue([]),
      decision: 'ALLOW' as const, effect_status: 'READ_COMMITTED', timestamp: new Date().toISOString(),
      expires_at: new Date(Date.now() + 3600_000).toISOString(),
      runtime_identity: 't', kid: 'v0.1-local',
    };
    const sig = signReceipt(unsigned, kp.privateKey);
    assert.equal(verifyReceipt({ ...unsigned, signature: sig }, kp.publicKey), true);
    assert.equal(verifyReceipt({ ...unsigned, output_hash: hashValue([{ evil: 1 }]), signature: sig }, kp.publicKey), false);
    // strict-by-default: a legacy payload signed WITHOUT expiry verifies only on explicit opt-in
    const { expires_at: _dropped, ...legacyFields } = unsigned;
    void _dropped;
    const legacySig = signReceipt(legacyFields, kp.privateKey);
    assert.equal(verifyReceipt({ ...legacyFields, signature: legacySig }, kp.publicKey), false);
    assert.equal(verifyReceipt({ ...legacyFields, signature: legacySig }, kp.publicKey, { allowMissingExpiry: true }), true);
  });

  it('end-to-end: dangerous email-everything is denied or narrowed', () => {
    const kp = generateEd25519();
    const eng = new BoundaryEngine({ policy: POLICY, privateKeyPem: kp.privateKey });
    const r = eng.execute({
      action_id: 'e2e-1', principal: { type: 'agent', id: 'support-agent', tenant: 'acme' },
      purpose: 'customer-support', resource: 'customer', operation: 'customer.search',
      sql: 'SELECT * FROM customers;', classification: 'INTERNAL', destination: 'support-ui',
    }, [{ id: 1, name: 'Ada', status: 'active', ssn: '000', tenant: 'acme' }]);
    assert.equal(r.decision, 'TRANSFORM');
    assert.ok((r.effective_sql ?? '').includes('tenant'));
    assert.deepEqual(r.filtered_rows, [{ id: 1, name: 'Ada', status: 'active' }]);
    assert.ok(r.receipt && verifyReceipt(r.receipt, kp.publicKey));
  });

  it('effect idempotency: same key binds same effect', async () => {
    const { EffectLedger } = await import('../core/effects.js');
    const l = new EffectLedger();
    const a = l.authorize('k1');
    const b = l.authorize('k1');
    assert.equal(a.effect_id, b.effect_id);
  });
});
