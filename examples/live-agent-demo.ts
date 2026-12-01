// Runnable end-to-end demo showing Agent Enforcement Boundary protecting
// an AI agent's MCP tool calls, SQL queries, and outbound HTTP requests.
import assert from 'node:assert/strict';

process.env.BOUNDARY_LOG_LEVEL ??= 'warn';

async function main() {
  const { createBoundary, BoundaryError } = await import('../index.js');

  const boundary = createBoundary({
    policy: {
      policy_version: 'demo-v0.5',
      default_deny: true,
      on_error: 'deny',
      rules: [
        {
          id: 'allow-support-customer-search',
          permit: true,
          principal: 'support-agent',
          operation: 'customer.search',
          when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
          transform: { max_rows: 25, allowed_fields: ['id', 'name', 'status', 'profile'] },
          effects: 'READ',
        },
        {
          id: 'allow-support-sql',
          permit: true,
          principal: 'support-agent',
          operation: 'db.query',
          when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
          transform: { max_rows: 25, allowed_fields: ['id', 'name', 'status'] },
          effects: 'READ',
        },
        {
          id: 'allow-crm-webhook',
          permit: true,
          principal: 'support-agent',
          operation: 'http.post',
          when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
          egress: { allowed_destinations: ['api.crm.example.com'] },
          effects: 'SEND',
        },
        {
          id: 'forbid-bulk-export',
          permit: false,
          principal: '*',
          operation: 'customer.export',
        },
      ],
    },
  });

  console.log('\n=== Agent Enforcement Boundary v0.5.0: Live Guard Demo ===\n');

  // 1. MCP Tool Guard + Recursive Nested PII Stripping
  const toolOut = await boundary.guardTool(
    {
      tool: 'customer.search',
      principal: 'support-agent',
      tenant: 'acme',
      purpose: 'customer-support',
      args: { query: 'Alice' },
    },
    async () => ({
      id: 'cust_101',
      name: 'Alice Sharma',
      status: 'active',
      internal_notes: 'VIP escalation flag',
      profile: {
        name: 'Alice S.',
        ssn: '123-45-6789',
      },
    }),
  );
  assert.equal(boundary.verifyReceipt(toolOut.receipt), true);
  console.log('1. [PASS] guardTool (customer.search):');
  console.log('   Returned to LLM :', JSON.stringify(toolOut.data));
  console.log('   Stripped fields :', toolOut.removedFields.join(', '));
  console.log('   Receipt valid   :', boundary.verifyReceipt(toolOut.receipt), `(decision=${toolOut.decision})`);

  // 2. Denied Tool Execution (Handler is NEVER called)
  let exportHandlerCalls = 0;
  try {
    await boundary.guardTool(
      {
        tool: 'customer.export',
        principal: 'support-agent',
        tenant: 'acme',
        purpose: 'customer-support',
      },
      async () => {
        exportHandlerCalls++;
        return { dumped: true };
      },
    );
    assert.fail('Expected customer.export to be denied');
  } catch (err) {
    assert.ok(err instanceof BoundaryError);
    assert.equal(exportHandlerCalls, 0);
    console.log('\n2. [BLOCKED] guardTool (customer.export):');
    console.log(`   Error           : [${err.code}] ${err.message}`);
    console.log(`   Handler calls   : ${exportHandlerCalls} (blocked before execution)`);
  }

  // 3a. SQL Query Narrowing (SELECT * narrowed + tenant-scoped + LIMIT bounded)
  let executedSql = '';
  const queryOut = await boundary.guardQuery(
    {
      principal: 'support-agent',
      tenant: 'acme',
      purpose: 'customer-support',
      sql: 'SELECT * FROM customers;',
    },
    async (effectiveSql) => {
      executedSql = effectiveSql;
      return [{ id: 'cust_101', name: 'Alice Sharma', status: 'active', ssn: '123-45-6789' }];
    },
  );
  console.log('\n3a. [PASS] guardQuery (SELECT * narrowed):');
  console.log('   Executed SQL    :', executedSql);
  console.log('   Filtered rows   :', JSON.stringify(queryOut.rows));

  // 3b. SQL Smuggling Defense (DB executor is NEVER called)
  let smuggledDbCalls = 0;
  try {
    await boundary.guardQuery(
      {
        principal: 'support-agent',
        tenant: 'acme',
        purpose: 'customer-support',
        sql: 'SELECT id FROM customers WHERE 1=1 UNION SELECT secret FROM vault;',
      },
      async () => {
        smuggledDbCalls++;
        return [];
      },
    );
    assert.fail('Expected SQL UNION smuggling to be rejected');
  } catch (err) {
    assert.ok(err instanceof BoundaryError);
    assert.equal(smuggledDbCalls, 0);
    console.log('\n3b. [BLOCKED] guardQuery (prompt-injected UNION query):');
    console.log(`   Error           : [${err.code}] ${err.message}`);
    console.log(`   DB calls        : ${smuggledDbCalls} (blocked before DB execution)`);
  }

  // 4. Outbound HTTP SSRF Defense (fetch is NEVER called)
  let ssrfFetchCalls = 0;
  for (const dangerousUrl of [
    'http://169.254.169.254/latest/meta-data/',
    'http://0x7f.0.0.1:8080/admin',
  ]) {
    try {
      await boundary.guardFetch(
        {
          method: 'GET',
          url: dangerousUrl,
          principal: 'support-agent',
          tenant: 'acme',
          purpose: 'customer-support',
        },
        async () => {
          ssrfFetchCalls++;
          return new Response('should never happen');
        },
      );
      assert.fail(`Expected SSRF URL ${dangerousUrl} to be blocked`);
    } catch (err) {
      assert.ok(err instanceof BoundaryError);
    }
  }
  assert.equal(ssrfFetchCalls, 0);
  console.log('\n4. [BLOCKED] guardFetch (AWS metadata + hex loopback SSRF):');
  console.log(`   Fetch calls     : ${ssrfFetchCalls} (both blocked before network I/O)`);
  console.log('\nDemo complete: all 4 boundary invariants enforced.\n');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
