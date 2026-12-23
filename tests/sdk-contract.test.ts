import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { evaluate, narrowSelect, filterRows, isAttenuated, simulate, checkSsrf } from '../sdk/typescript/src/index.js';

// TS SDK ≡ Python SDK semantics (contract). Python mirror: sdk/python/tests/test_boundary_sdk.py.
describe('sdk contract', () => {
  it('passes shared core-parity.json fixture', () => {
    const fx = JSON.parse(readFileSync('tests/fixtures/core-parity.json', 'utf8'));
    for (const c of fx.policy_cases) {
      assert.equal(evaluate(fx.policy, c.req).decision, c.expect, c.name);
    }
    for (const badSql of fx.sql_reject) {
      assert.throws(() => narrowSelect(badSql, { allowed_fields: ['id'], max_rows: 5 }), badSql);
    }
    for (const rw of fx.sql_rewrite) {
      assert.equal(
        narrowSelect(rw.sql, { allowed_fields: rw.allowed_fields, max_rows: rw.max_rows }).effective_sql,
        rw.expected,
      );
    }
    for (const fc of fx.filter_cases) {
      assert.deepEqual(filterRows(fc.rows, fc.allowed_fields).filtered, fc.expected);
    }
    for (const url of fx.ssrf_reject) {
      assert.throws(() => checkSsrf(url), url);
    }
  });
  it('evaluate ALLOW/DENY parity', () => {
    const pol = { policy_version: 't', default_deny: true, on_error: 'deny' as const, rules: [{ id: 'a', permit: true, principal: 'support-agent', operation: 'customer.search' }] };
    assert.equal(evaluate(pol, { action_id: '1', principal: { type: 'agent', id: 'support-agent' }, resource: 'c', operation: 'customer.search' }).decision, 'ALLOW');
    assert.equal(evaluate(pol, { action_id: '2', principal: { type: 'agent', id: 'x' }, resource: 'c', operation: 'customer.search' }).decision, 'DENY');
  });
  it('narrow + filter parity', () => {
    const r = narrowSelect('SELECT * FROM customers WHERE id = 1 ORDER BY id DESC;', {
      allowed_fields: ['id'],
      max_rows: 5,
      tenant_field: 'tenant',
      tenant_value: 'acme',
    });
    assert.equal(r.effective_sql, "SELECT id FROM customers WHERE (id = 1) AND tenant = 'acme' ORDER BY id DESC LIMIT 5");
    assert.deepEqual(
      filterRows([{ id: 1, profile: { name: 'a', ssn: 'x' }, internal: { name: 'b' } }], ['id', 'profile.name']).filtered,
      [{ id: 1, profile: { name: 'a' } }],
    );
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
