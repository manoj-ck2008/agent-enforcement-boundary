import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  BoundaryError,
  createBoundary,
  createMcpToolGuard,
  delegate,
  delegatedPrincipal,
  guardPgPool,
  guardToolMap,
  pgExplain,
  type PolicyFile,
  type Principal,
} from '../index.js';

const ADAPTER_POLICY: PolicyFile = {
  policy_version: 'adapters-v1',
  default_deny: true,
  on_error: 'deny',
  rules: [
    {
      id: 'allow-search',
      permit: true,
      principal: 'support-agent',
      operation: 'customer.search',
      when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
      transform: {
        max_rows: 10,
        allowed_fields: ['id', 'profile.name'],
        mask_fields: ['profile.name'],
      },
      effects: 'READ',
    },
    {
      id: 'allow-sql',
      permit: true,
      principal: 'support-agent',
      operation: 'db.query',
      when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
      transform: {
        max_rows: 15,
        allowed_fields: ['id', 'name', 'status'],
        allowed_filter_fields: ['status'],
        tenant_field: 'org_id',
      },
      effects: 'READ',
    },
    {
      id: 'forbid-export',
      permit: false,
      principal: '*',
      operation: 'customer.export',
    },
  ],
};

describe('structural ecosystem adapters: MCP, Postgres pg, Vercel AI SDK (Slice 7)', () => {
  it('createMcpToolGuard filters JSON inside content[].text and structuredContent and attaches receipt _meta', async () => {
    const boundary = createBoundary({ policy: ADAPTER_POLICY });
    const guard = createMcpToolGuard(
      boundary,
      () => ({ principal: 'support-agent', tenant: 'acme', purpose: 'customer-support' }),
      { attachReceiptMeta: true },
    );

    const out = await guard(
      { params: { name: 'customer.search', arguments: { query: 'Ada' } } },
      async () => ({
        content: [
          {
            type: 'text',
            text: JSON.stringify({
              id: 'c1',
              profile: { name: 'Ada Lovelace', ssn: '999-00-1111' },
              secret: 'drop-me',
            }),
          },
        ],
        structuredContent: {
          id: 'c1',
          profile: { name: 'Ada Lovelace', ssn: '999-00-1111' },
        },
      }),
    );

    const parsedText = JSON.parse(out.content[0].text!);
    assert.deepEqual(parsedText, { id: 'c1', profile: { name: '[REDACTED]' } });
    assert.deepEqual(out.structuredContent, { id: 'c1', profile: { name: '[REDACTED]' } });
    assert.ok(out._meta && typeof out._meta.boundary_receipt === 'object');

    // returnErrorResultOnDeny returns MCP isError: true without calling downstream tool
    const errorGuard = createMcpToolGuard(
      boundary,
      () => ({ principal: 'support-agent', tenant: 'acme', purpose: 'customer-support' }),
      { returnErrorResultOnDeny: true },
    );
    let downstreamCalls = 0;
    const denied = await errorGuard(
      { params: { name: 'customer.export', arguments: {} } },
      async () => {
        downstreamCalls++;
        return { content: [] };
      },
    );
    assert.equal(downstreamCalls, 0);
    assert.equal(denied.isError, true);
    assert.ok(denied.content[0].text?.includes('AuthorizationDenied'));
  });

  it('guardPgPool narrows SQL, threads $1 parameter values, filters rows, and blocks SQLi before pool.query', async () => {
    const boundary = createBoundary({ policy: ADAPTER_POLICY });
    const queries: { sql: string; values: unknown[] }[] = [];

    const fakePool = {
      async query(sql: string, values: unknown[] = []) {
        queries.push({ sql, values });
        return {
          rows: [{ id: 1, name: 'Ada', status: 'active', ssn: 'secret-ssn' }],
          rowCount: 1,
        };
      },
    };

    const db = guardPgPool(fakePool, boundary, {
      principal: 'support-agent',
      tenant: 'acme',
      purpose: 'customer-support',
    });

    const res = await db.query(
      'SELECT * FROM customers WHERE status = $1 ORDER BY id DESC LIMIT 100',
      ['active'],
    );

    assert.equal(queries.length, 1);
    assert.equal(
      queries[0].sql,
      "SELECT id, name, status FROM customers WHERE (status = $1) AND org_id = 'acme' ORDER BY id DESC LIMIT 15",
    );
    assert.deepEqual(queries[0].values, ['active']);
    assert.deepEqual(res.rows, [{ id: 1, name: 'Ada', status: 'active' }]);

    await assert.rejects(
      () => db.query('SELECT id FROM customers WHERE id = 1; DROP TABLE customers'),
      (err: unknown) => err instanceof BoundaryError && err.code === 'TransformationError',
    );
    assert.equal(queries.length, 1);
  });

  it('guardToolMap and boundary.guardTools wrap Vercel AI SDK-style tool objects in one line', async () => {
    const boundary = createBoundary({ policy: ADAPTER_POLICY });
    let exportCalls = 0;

    const rawTools = {
      searchCustomer: {
        operation: 'customer.search',
        description: 'Search customers',
        inputSchema: { type: 'object' },
        async execute(args: { query: string }) {
          return {
            id: `match-${args.query}`,
            profile: { name: 'Ada', ssn: '000-00-0000' },
          };
        },
      },
      'customer.export': {
        description: 'Export all customers',
        inputSchema: { type: 'object' },
        async execute(_args?: Record<string, unknown>) {
          exportCalls++;
          return { exported: true };
        },
      },
    };

    const safeTools = boundary.guardTools(rawTools, {
      principal: 'support-agent',
      tenant: 'acme',
      purpose: 'customer-support',
    });

    assert.equal(safeTools.searchCustomer.description, 'Search customers');
    assert.deepEqual(safeTools.searchCustomer.inputSchema, { type: 'object' });

    const searchOut = await safeTools.searchCustomer.execute!({ query: 'ada' });
    assert.deepEqual(searchOut, { id: 'match-ada', profile: { name: '[REDACTED]' } });

    await assert.rejects(
      () => safeTools['customer.export'].execute!({}),
      (err: unknown) => err instanceof BoundaryError && err.code === 'AuthorizationDenied',
    );
    assert.equal(exportCalls, 0);

    // Also verify standalone guardToolMap export works identically
    const directWrapped = guardToolMap(boundary, rawTools, {
      principal: 'support-agent',
      tenant: 'acme',
      purpose: 'customer-support',
    });
    const out2 = await directWrapped.searchCustomer.execute!({ query: 'grace' });
    assert.deepEqual(out2, { id: 'match-grace', profile: { name: '[REDACTED]' } });
  });

  it('guardPgPool supports QueryConfig objects, pgExplain validates options, and delegate honors delegateId & Principal typing', async () => {
    const boundary = createBoundary({ policy: ADAPTER_POLICY });
    const received: unknown[] = [];
    const fakePool = {
      async query(textOrCfg: unknown) {
        received.push(textOrCfg);
        return { rows: [{ id: 7, name: 'Grace', status: 'active', ssn: 'drop' }], rowCount: 1 };
      },
    };
    const db = guardPgPool(fakePool, boundary, {
      principal: 'support-agent',
      tenant: 'acme',
      purpose: 'customer-support',
    });
    const res = await db.query({ text: 'SELECT * FROM customers WHERE status = $1', values: ['active'], name: 'q_active' });
    assert.deepEqual(res.rows, [{ id: 7, name: 'Grace', status: 'active' }]);
    assert.equal((received[0] as { name?: string }).name, 'q_active');
    await assert.rejects(() => db.query({ text: 123 as never }), /config object/i);

    assert.throws(() => pgExplain('SELECT id FROM t', { allowed_fields: [], max_rows: 5 }), /non-empty/);
    assert.ok(pgExplain('SELECT id FROM t', { allowed_fields: ['id'], max_rows: 5 }).includes('tenant predicate omitted'));
    assert.ok(
      pgExplain('SELECT id FROM t', { allowed_fields: ['id'], max_rows: 5, tenant_field: 'org_id', tenant_value: 'acme' }).includes(
        'tenant predicate applied (org_id)',
      ),
    );

    const p: Principal = delegatedPrincipal('parent-agent', 'child-agent', ['root-agent'], 'acme');
    assert.equal(p.type, 'agent');
    assert.equal(p.tenant, 'acme');
    assert.deepEqual(p.delegated_from, ['root-agent', 'parent-agent']);

    const cap = {
      capability_version: '1' as const,
      id: 'c1',
      principal: { type: 'agent', id: 'parent-agent' },
      resource: { type: 'customer', scope: { tenant: 'acme' } },
      operation: { type: 'search' },
      effects: { type: 'READ' as const },
    };
    const delegated = delegate(cap, { ...cap, id: 'c2' }, { delegateId: 'worker-9', parentTenant: 'acme', childTenant: 'acme' });
    assert.equal(delegated.principal.id, 'worker-9');
  });
});
