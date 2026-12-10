import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { filterRows } from '../core/transform.js';
import { createBoundary, type PolicyFile } from '../index.js';

describe('dot-path recursive response filtering and masking (Slice 2)', () => {
  it('applies the shared tool mask fixture through both SDK wrappers', async () => {
    const fixture = JSON.parse(readFileSync('tests/fixtures/tool-mask.json', 'utf8'));
    const call = { tool: 'lookup', args: {}, principal: 'tester' };
    for (const { transform, expected } of fixture.cases) {
      const boundary = createBoundary({ policy: {
        policy_version: 'fixture', default_deny: true, on_error: 'deny',
        rules: [{ id: 'lookup', permit: true, operation: 'lookup', transform }],
      } });
      const execute = () => fixture.input;
      assert.deepEqual((await boundary.guardTool(call, execute)).data, expected);
      const tools = boundary.guardTools({ lookup: { execute } }, call);
      assert.deepEqual(await tools.lookup.execute(), expected);
    }
  });

  it('enforces exact dot-paths without leaking identically named keys in sibling subtrees', () => {
    const rows = [
      {
        id: 'u1',
        profile: { name: 'Alice', email: 'alice@example.com', ssn: '999-00-1111' },
        internal_audit: { name: 'Secret Auditor', email: 'sec@corp.internal', notes: 'classified' },
        orders: [
          { id: 'o1', total: 4200, card_last4: '4242' },
          { id: 'o2', total: 1900, card_last4: '1111' },
        ],
      },
    ];

    const { filtered, removed } = filterRows(rows, ['id', 'profile.name', 'profile.email', 'orders.total']);
    assert.deepEqual(filtered, [
      {
        id: 'u1',
        profile: { name: 'Alice', email: 'alice@example.com' },
        orders: [{ total: 4200 }, { total: 1900 }],
      },
    ]);
    assert.ok(removed.includes('profile.ssn'));
    assert.ok(removed.includes('internal_audit'));
    assert.ok(removed.includes('orders.id'));
    assert.ok(removed.includes('orders.card_last4'));
  });

  it('supports wildcard subtrees (profile.*) and deterministic field masking', () => {
    const rows = [
      {
        id: 'u1',
        profile: { name: 'Alice', phone: '+91-9999999999', city: 'Bengaluru' },
        secret_token: 'tok_live_abc',
      },
    ];

    const { filtered } = filterRows(rows, ['id', 'profile.*'], {
      mask_fields: ['profile.phone'],
    });

    assert.deepEqual(filtered, [
      {
        id: 'u1',
        profile: { name: 'Alice', phone: '[REDACTED]', city: 'Bengaluru' },
      },
    ]);
  });

  it('strips prototype-pollution keys even if present in input payloads', () => {
    const poisoned = JSON.parse('{"id":"1","__proto__":{"polluted":true},"constructor":{"bad":1},"name":"ok"}');
    const { filtered, removed } = filterRows([poisoned], ['id', 'name', '__proto__', 'constructor']);
    assert.deepEqual(filtered, [{ id: '1', name: 'ok' }]);
    assert.ok(removed.includes('__proto__'));
    assert.ok(removed.includes('constructor'));
  });

  it('applies dot-path filtering and mask_fields end-to-end via createBoundary.guardTool', async () => {
    const policy: PolicyFile = {
      policy_version: 'path-filter-v1',
      default_deny: true,
      on_error: 'deny',
      rules: [
        {
          id: 'search',
          permit: true,
          principal: 'support-agent',
          operation: 'customer.get',
          transform: {
            max_rows: 10,
            allowed_fields: ['id', 'profile.name', 'profile.phone'],
            mask_fields: ['profile.phone'],
          },
          effects: 'READ',
        },
      ],
    };

    const boundary = createBoundary({ policy });
    const out = await boundary.guardTool(
      { tool: 'customer.get', principal: 'support-agent', tenant: 'acme' },
      async () => ({
        id: 'c-1',
        profile: { name: 'Ada', phone: '555-0199', ssn: '000-00-0000' },
        internal_audit: { name: 'Hidden', phone: '555-9999' },
      }),
    );

    assert.deepEqual(out.data, {
      id: 'c-1',
      profile: { name: 'Ada', phone: '[REDACTED]' },
    });
    assert.ok(out.removedFields.includes('profile.ssn'));
    assert.ok(out.removedFields.includes('internal_audit'));
  });
});
