import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { evaluate, narrowSelect, filterRows, isAttenuated, simulate } from '../sdk/typescript/src/index.js';

// TS SDK ≡ Python SDK semantics (contract). Python mirror: sdk/python/boundary_sdk/__init__.py::selftest.
describe('sdk contract', () => {
  it('evaluate ALLOW/DENY parity', () => {
    const pol = { policy_version: 't', default_deny: true, on_error: 'deny' as const, rules: [{ id: 'a', permit: true, principal: 'support-agent', operation: 'customer.search' }] };
    assert.equal(evaluate(pol, { action_id: '1', principal: { type: 'agent', id: 'support-agent' }, resource: 'c', operation: 'customer.search' }).decision, 'ALLOW');
    assert.equal(evaluate(pol, { action_id: '2', principal: { type: 'agent', id: 'x' }, resource: 'c', operation: 'customer.search' }).decision, 'DENY');
  });
  it('narrow + filter parity', () => {
    const r = narrowSelect('SELECT * FROM customers;', { allowed_fields: ['id'], max_rows: 5 });
    assert.ok(r.effective_sql.startsWith('SELECT id'));
    assert.deepEqual(filterRows([{ id: 1, ssn: 'x' }], ['id']).filtered, [{ id: 1 }]);
  });
  it('attenuation parity', () => {
    const parent = { capability_version: '1' as const, id: 'p', principal: { type: 'a', id: 'a' }, resource: { type: 'c' }, operation: { type: 'q' }, constraints: { allowed_fields: ['id', 'name'], max_rows: 10 }, effects: { type: 'READ' as const } };
    assert.equal(isAttenuated({ ...parent, id: 'c', constraints: { allowed_fields: ['id'], max_rows: 5 } }, parent), true);
    assert.equal(isAttenuated({ ...parent, id: 'c2', constraints: { allowed_fields: ['id', 'ssn'], max_rows: 5 } }, parent), false);
  });
  it('simulate returns policy hash', () => {
    const pol = { policy_version: 't', rules: [{ id: 'a', permit: true, principal: 'support-agent', operation: 'o' }] };
    const s = simulate(pol, { action_id: '1', principal: { type: 'agent', id: 'support-agent' }, resource: 'r', operation: 'o' });
    assert.ok(s.policy_hash && s.policy_hash.length === 64);
  });
});
