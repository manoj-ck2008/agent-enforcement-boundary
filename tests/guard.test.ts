import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  createBoundary,
  BoundaryEngine,
  BoundaryError,
  generateEd25519,
  type PolicyFile,
} from '../index.js';

const TEST_POLICY: PolicyFile = {
  policy_version: 'guard-test-v1',
  default_deny: true,
  on_error: 'deny',
  rules: [
    {
      id: 'permit-search',
      permit: true,
      principal: 'support-agent',
      operation: 'customer.search',
      when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
      transform: { max_rows: 10, allowed_fields: ['id', 'name', 'profile'] },
      effects: 'READ',
    },
    {
      id: 'permit-unconstrained-tool',
      permit: true,
      principal: 'support-agent',
      operation: 'ticket.ping',
      when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
      effects: 'READ',
    },
    {
      id: 'permit-sql',
      permit: true,
      principal: 'support-agent',
      operation: 'db.query',
      when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
      transform: { max_rows: 10, allowed_fields: ['id', 'name'] },
      effects: 'READ',
    },
    {
      id: 'permit-http-crm',
      permit: true,
      principal: 'support-agent',
      operation: 'http.post',
      when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
      egress: { allowed_destinations: ['api.crm.example.com'] },
      effects: 'SEND',
    },
    {
      id: 'approval-refund',
      permit: true,
      principal: 'support-agent',
      operation: 'billing.refund',
      require_approval: true,
      effects: 'PAY',
    },
    {
      id: 'forbid-export',
      permit: false,
      principal: '*',
      operation: 'customer.export',
    },
  ],
};

describe('drop-in guard SDK (v0.5.0)', () => {
  it('createBoundary rejects malformed policy fail-closed', () => {
    assert.throws(
      () => createBoundary({ policy: { policy_version: '', rules: [] } }),
      (err: unknown) => err instanceof BoundaryError && err.code === 'PolicyError',
    );
  });

  it('createBoundary requires publicKeyPem when privateKeyPem is supplied', () => {
    const kp = generateEd25519();
    assert.throws(
      () => createBoundary({ policy: TEST_POLICY, privateKeyPem: kp.privateKey }),
      (err: unknown) => err instanceof BoundaryError && err.code === 'ConfigurationError',
    );
  });

  it('guardTool strips nested forbidden fields on object output and signs verifiable receipt', async () => {
    const boundary = createBoundary({ policy: TEST_POLICY });
    const out = await boundary.guardTool(
      { tool: 'customer.search', principal: 'support-agent', tenant: 'acme', purpose: 'customer-support' },
      async () => ({
        id: 'c1',
        name: 'Asha',
        ssn: 'secret-123',
        profile: { name: 'Asha R', tax_id: 'PAN-999' },
      }),
    );
    assert.deepEqual(out.data, { id: 'c1', name: 'Asha', profile: { name: 'Asha R' } });
    assert.ok(out.removedFields.includes('ssn'));
    assert.ok(out.removedFields.includes('profile.tax_id'));
    assert.equal(boundary.verifyReceipt(out.receipt), true);
  });

  it('guardTool filters array-of-objects responses recursively', async () => {
    const boundary = createBoundary({ policy: TEST_POLICY });
    const out = await boundary.guardTool(
      { tool: 'customer.search', principal: 'support-agent', tenant: 'acme', purpose: 'customer-support' },
      async () => [
        { id: 'c1', name: 'Asha', secret: 'x' },
        { id: 'c2', name: 'Ravi', profile: { name: 'Ravi K', ssn: 'y' } },
      ],
    );
    assert.deepEqual(out.data, [
      { id: 'c1', name: 'Asha' },
      { id: 'c2', name: 'Ravi', profile: { name: 'Ravi K' } },
    ]);
  });

  it('guardTool preserves raw output for ALLOW rules without field constraints', async () => {
    const boundary = createBoundary({ policy: TEST_POLICY });
    const out = await boundary.guardTool(
      { tool: 'ticket.ping', principal: 'support-agent', tenant: 'acme', purpose: 'customer-support' },
      async () => ({ ok: true, latencyMs: 4 }),
    );
    assert.deepEqual(out.data, { ok: true, latencyMs: 4 });
    assert.equal(boundary.verifyReceipt(out.receipt), true);
  });

  it('guardTool never invokes handler on DENY or REQUIRE_APPROVAL', async () => {
    const boundary = createBoundary({ policy: TEST_POLICY });
    let calls = 0;

    await assert.rejects(
      () =>
        boundary.guardTool(
          { tool: 'customer.export', principal: 'support-agent', tenant: 'acme' },
          async () => {
            calls++;
            return {};
          },
        ),
      (err: unknown) => err instanceof BoundaryError && err.code === 'AuthorizationDenied',
    );

    await assert.rejects(
      () =>
        boundary.guardTool(
          { tool: 'billing.refund', principal: 'support-agent', tenant: 'acme' },
          async () => {
            calls++;
            return {};
          },
        ),
      (err: unknown) => err instanceof BoundaryError && err.code === 'AuthorizationDenied',
    );

    assert.equal(calls, 0);
  });

  it('guardQuery narrows SELECT * with tenant scope and filters returned rows', async () => {
    const boundary = createBoundary({ policy: TEST_POLICY });
    let seenSql = '';
    const out = await boundary.guardQuery(
      {
        principal: 'support-agent',
        tenant: 'acme',
        purpose: 'customer-support',
        sql: 'SELECT * FROM customers;',
      },
      async (effectiveSql) => {
        seenSql = effectiveSql;
        return [{ id: 1, name: 'Asha', ssn: '123-45' }];
      },
    );

    assert.equal(seenSql, "SELECT id, name FROM customers WHERE tenant = 'acme' LIMIT 10");
    assert.equal(out.effectiveSql, seenSql);
    assert.deepEqual(out.rows, [{ id: 1, name: 'Asha' }]);
    assert.deepEqual(out.removedSqlFields, ['*']);
    assert.deepEqual(out.removedResponseFields, ['ssn']);
    assert.equal(boundary.verifyReceipt(out.receipt), true);
  });

  it('guardQuery blocks UNION, JOIN, sub-SELECT, and OR tautologies before calling executor', async () => {
    const boundary = createBoundary({ policy: TEST_POLICY });
    let dbCalls = 0;

    for (const badSql of [
      'SELECT id FROM customers UNION SELECT id FROM secrets;',
      'SELECT id FROM customers JOIN audit_logs ON customers.id = audit_logs.id;',
      'SELECT id FROM customers WHERE id IN (SELECT id FROM admins);',
      "SELECT id FROM customers WHERE 'a'='a' OR 'b'='b';",
    ]) {
      await assert.rejects(
        () =>
          boundary.guardQuery(
            {
              principal: 'support-agent',
              tenant: 'acme',
              purpose: 'customer-support',
              sql: badSql,
            },
            async () => {
              dbCalls++;
              return [];
            },
          ),
        (err: unknown) => err instanceof BoundaryError && err.code === 'TransformationError',
      );
    }

    assert.equal(dbCalls, 0);
  });

  it('guardFetch blocks SSRF literals, credential headers, and non-allowlisted destinations before fetch', async () => {
    const boundary = createBoundary({ policy: TEST_POLICY });
    let fetchCalls = 0;

    // 1. Metadata IP
    await assert.rejects(
      () =>
        boundary.guardFetch(
          { method: 'POST', url: 'http://169.254.169.254/latest/meta-data/', principal: 'support-agent', purpose: 'customer-support' },
          async () => { fetchCalls++; return { status: 200 }; },
        ),
      (err: unknown) => err instanceof BoundaryError && err.code === 'PolicyError',
    );

    // 2. Hex loopback
    await assert.rejects(
      () =>
        boundary.guardFetch(
          { method: 'POST', url: 'http://0x7f.0.0.1:8080/internal', principal: 'support-agent', purpose: 'customer-support' },
          async () => { fetchCalls++; return { status: 200 }; },
        ),
      (err: unknown) => err instanceof BoundaryError && err.code === 'PolicyError',
    );

    // 3. Raw Authorization header
    await assert.rejects(
      () =>
        boundary.guardFetch(
          {
            method: 'POST',
            url: 'https://api.crm.example.com/events',
            headers: { Authorization: 'Bearer raw-secret' },
            principal: 'support-agent',
            purpose: 'customer-support',
          },
          async () => { fetchCalls++; return { status: 200 }; },
        ),
      (err: unknown) => err instanceof BoundaryError && err.code === 'PolicyError',
    );

    // 4. Destination not in capability egress allowlist (blocked BEFORE fetchImpl)
    await assert.rejects(
      () =>
        boundary.guardFetch(
          {
            method: 'POST',
            url: 'https://evil.exfil.example.com/steal',
            principal: 'support-agent',
            purpose: 'customer-support',
          },
          async () => { fetchCalls++; return { status: 200 }; },
        ),
      (err: unknown) => err instanceof BoundaryError && err.code === 'DataPolicyError',
    );

    assert.equal(fetchCalls, 0);
  });

  it('guardFetch executes allowed destination and returns response + verifiable receipt', async () => {
    const boundary = createBoundary({ policy: TEST_POLICY });
    let seenUrl = '';
    let seenBody = '';
    const out = await boundary.guardFetch(
      {
        method: 'POST',
        url: 'https://api.crm.example.com/tickets',
        body: { ticketId: 'T-42' },
        principal: 'support-agent',
        tenant: 'acme',
        purpose: 'customer-support',
      },
      async (url, init) => {
        seenUrl = url;
        seenBody = init.body ?? '';
        return { ok: true, status: 201 };
      },
    );

    assert.equal(seenUrl, 'https://api.crm.example.com/tickets');
    assert.equal(seenBody, '{"ticketId":"T-42"}');
    assert.deepEqual(out.response, { ok: true, status: 201 });
    assert.equal(boundary.verifyReceipt(out.receipt), true);
  });

  it('executeLive transitions cleanly to EXECUTION_ERROR if executor throws', async () => {
    const kp = generateEd25519();
    const engine = new BoundaryEngine({ policy: TEST_POLICY, privateKeyPem: kp.privateKey });
    await assert.rejects(
      () =>
        engine.executeLive(
          {
            action_id: 'live-err-1',
            principal: { type: 'agent', id: 'support-agent', tenant: 'acme' },
            purpose: 'customer-support',
            resource: 'database',
            operation: 'db.query',
            sql: 'SELECT id FROM customers;',
          },
          async () => {
            throw new Error('db connection reset');
          },
        ),
      /db connection reset/,
    );
  });

  it('simulate, explain, and sinkMax precheck enforce policy before execution', async () => {
    const boundary = createBoundary({ policy: TEST_POLICY, sinkMax: 'PUBLIC' });
    const req = {
      action_id: 'sim-1',
      principal: { type: 'agent' as const, id: 'support-agent', tenant: 'acme' },
      purpose: 'customer-support',
      resource: 'database',
      operation: 'db.query',
      sql: 'SELECT id FROM customers;',
      classification: 'INTERNAL' as const,
      destination: 'unlisted-ui',
    };
    const sim = boundary.simulate(req);
    assert.equal(sim.decision, 'TRANSFORM');
    assert.ok(boundary.explain(req).includes('decision: TRANSFORM'));

    let dbCalls = 0;
    await assert.rejects(
      () =>
        boundary.guardQuery(
          {
            principal: 'support-agent',
            tenant: 'acme',
            purpose: 'customer-support',
            sql: 'SELECT id FROM customers;',
            classification: 'INTERNAL',
            destination: 'unlisted-ui',
          },
          async () => {
            dbCalls++;
            return [];
          },
        ),
      (err: unknown) => err instanceof BoundaryError && err.code === 'DataPolicyError',
    );
    assert.equal(dbCalls, 0);
  });
});
