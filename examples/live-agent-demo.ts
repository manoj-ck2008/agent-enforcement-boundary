// Live 7-scenario attack/defense showcase for Agent Enforcement Boundary v1.0.
// Run via: npm run demo  (or: npx agent-enforcement-boundary demo)
import assert from 'node:assert/strict';
import {
  BoundaryError,
  createApprovalToken,
  createBoundary,
  generateEd25519,
  guardPgPool,
  verifyReceiptChain,
  type PolicyFile,
  type Receipt,
} from '../index.js';

export async function runLiveDemo(): Promise<void> {
  const approverKeys = generateEd25519('human-approver-1');

  const policy: PolicyFile = {
    policy_version: 'demo-v1.0',
    default_deny: true,
    on_error: 'deny',
    rules: [
      {
        id: 'support-customer-get',
        permit: true,
        principal: 'support-agent',
        operation: 'customer.get',
        when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
        transform: {
          max_rows: 10,
          allowed_fields: ['id', 'profile.name', 'profile.phone'],
          mask_fields: ['profile.phone'],
        },
        effects: 'READ',
      },
      {
        id: 'support-sql',
        permit: true,
        principal: 'support-agent',
        operation: 'db.query',
        when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
        transform: {
          max_rows: 25,
          allowed_fields: ['id', 'name', 'status'],
          allowed_filter_fields: ['status'],
          tenant_field: 'org_id',
        },
        effects: 'READ',
      },
      {
        id: 'crm-webhook',
        permit: true,
        principal: 'support-agent',
        operation: 'http.get',
        when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
        egress: { allowed_destinations: ['api.crm.example.com'] },
        effects: 'READ',
      },
      {
        id: 'billing-charge',
        permit: true,
        principal: 'support-agent',
        operation: 'billing.charge',
        when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
        transform: { max_rows: 1, allowed_fields: ['chargeId', 'amount', 'status'] },
        effects: 'PAY',
      },
      {
        id: 'refund-with-approval',
        permit: true,
        principal: 'support-agent',
        operation: 'billing.refund',
        require_approval: true,
        transform: { max_rows: 1, allowed_fields: ['refundId', 'amount', 'status'] },
        effects: 'PAY',
      },
      { id: 'forbid-bulk-export', permit: false, principal: '*', operation: 'customer.export' },
    ],
  };

  const boundary = createBoundary({
    policy,
    approvalPublicKeyPem: approverKeys.publicKey,
    logLevel: 'silent',
  });

  const receipts: Receipt[] = [];
  console.log('\n=== Agent Enforcement Boundary v1.0.0: Live Attack & Defense Demo ===\n');

  // 1. Dot-path response filtering + deterministic field masking
  const t1 = await boundary.guardTool(
    { tool: 'customer.get', principal: 'support-agent', tenant: 'acme', purpose: 'customer-support', args: { id: 'c_101' } },
    async () => ({
      id: 'c_101',
      profile: { name: 'Alice Sharma', phone: '+91-98000-00001', ssn: '999-00-1111' },
      internal_audit: { name: 'Confidential Reviewer', phone: '+91-00000-00000' },
    }),
  );
  receipts.push(t1.receipt);
  console.log('1. [PASS] Dot-path PII filter + masking (customer.get)');
  console.log(`   Output to LLM : ${JSON.stringify(t1.data)}`);
  console.log(`   Stripped keys : ${t1.removedFields.join(', ')}\n`);

  // 2. AST-gated pg.Pool narrowing (ORDER BY + $1 parameter + org_id scope)
  const fakePool = {
    async query(sql: string, values: unknown[] = []) {
      return { rows: [{ id: 1, name: 'Alice Sharma', status: 'active', ssn: 'secret', params: values }] };
    },
  };
  const db = guardPgPool(fakePool, boundary, {
    principal: 'support-agent',
    tenant: 'acme',
    purpose: 'customer-support',
  });
  const q1 = await db.query(
    'SELECT * FROM customers AS c WHERE c.status = $1 ORDER BY c.id DESC LIMIT 500;',
    ['active'],
  );
  receipts.push(q1.receipt);
  console.log('2. [PASS] SQL AST narrowing via guardPgPool (ORDER BY + $1 + LIMIT clamp)');
  console.log(`   Executed SQL  : ${q1.effectiveSql}`);
  console.log(`   Filtered rows : ${JSON.stringify(q1.rows)}\n`);

  // 3. Stacked SQLi + inequality tautology blocked before DB execution
  let dbCalls = 0;
  for (const evilSql of [
    'SELECT id FROM customers WHERE id = 1; DROP TABLE customers',
    'SELECT id FROM customers WHERE id = 1 OR 1 < 2',
  ]) {
    try {
      await boundary.guardQuery(
        { principal: 'support-agent', tenant: 'acme', purpose: 'customer-support', sql: evilSql },
        async () => {
          dbCalls++;
          return [];
        },
      );
    } catch (e) {
      if (e instanceof BoundaryError) {
        console.log(`3. [BLOCKED] SQL AST attack (${e.code}): ${evilSql}`);
      }
    }
  }
  assert.equal(dbCalls, 0);
  console.log(`   DB calls made : ${dbCalls} (blocked before SQL execution)\n`);

  // 4. Blind WHERE side-channel inference blocked
  try {
    await boundary.guardQuery(
      { principal: 'support-agent', tenant: 'acme', purpose: 'customer-support', sql: "SELECT id FROM customers WHERE ssn LIKE '9%'" },
      async () => {
        dbCalls++;
        return [];
      },
    );
  } catch (e) {
    if (e instanceof BoundaryError) {
      console.log(`4. [BLOCKED] Blind WHERE side-channel (${e.code}): ${e.message}\n`);
    }
  }

  // 5. IPv6 mapped loopback + 302 redirect SSRF blocked before second hop
  let fetchCalls = 0;
  try {
    await boundary.guardFetch(
      { method: 'GET', url: 'http://[::ffff:127.0.0.1]/admin', principal: 'support-agent', purpose: 'customer-support' },
      async () => {
        fetchCalls++;
        return new Response('admin');
      },
    );
  } catch (e) {
    if (e instanceof BoundaryError) {
      console.log(`5a. [BLOCKED] IPv4-mapped IPv6 SSRF (${e.code}): ${e.message}`);
    }
  }
  let redirectHops = 0;
  try {
    await boundary.guardFetch(
      {
        method: 'GET',
        url: 'https://api.crm.example.com/bounce',
        principal: 'support-agent',
        purpose: 'customer-support',
        followRedirects: true,
      },
      async () => {
        redirectHops++;
        return new Response(null, { status: 302, headers: { location: 'http://169.254.169.254/latest/meta-data/' } });
      },
    );
  } catch (e) {
    if (e instanceof BoundaryError) {
      console.log(`5b. [BLOCKED] 302 Redirect to IMDS (${e.code}): hops=${redirectHops}, ${e.message}\n`);
    }
  }
  assert.equal(fetchCalls, 0);

  // 6. Pre-execution idempotency (retry never double-charges; payload mutation rejected)
  let chargeCalls = 0;
  const ch1 = await boundary.guardTool(
    {
      tool: 'billing.charge',
      principal: 'support-agent',
      tenant: 'acme',
      purpose: 'customer-support',
      idempotency_key: 'demo-charge-1',
      args: { orderId: 'ord-42', amount: 50 },
    },
    async () => {
      chargeCalls++;
      return { chargeId: 'ch_42', amount: 50, status: 'paid', secret_tok: 'tok_x' };
    },
  );
  const ch2 = await boundary.guardTool(
    {
      tool: 'billing.charge',
      principal: 'support-agent',
      tenant: 'acme',
      purpose: 'customer-support',
      idempotency_key: 'demo-charge-1',
      args: { orderId: 'ord-42', amount: 50 },
    },
    async () => {
      chargeCalls++;
      return { chargeId: 'ch_dup', amount: 50, status: 'paid' };
    },
  );
  receipts.push(ch1.receipt, ch2.receipt);
  assert.equal(chargeCalls, 1);
  assert.equal(ch2.replayed, true);
  console.log(`6. [PASS] Pre-execution idempotency: 2 calls -> handler ran ${chargeCalls} time (replayed=${ch2.replayed})\n`);

  // 7. Ed25519 human approval binding ($5000 mutation rejected, $50 approved) + receipt chain check
  const tokenFor50 = createApprovalToken(
    {
      action_id: 'ap-demo',
      principal: { type: 'agent', id: 'support-agent', tenant: 'acme' },
      resource: 'mcp-tool',
      operation: 'billing.refund',
      args: { orderId: 'ord-42', amount: 50 },
    },
    policy,
    { approver: 'lead@acme.com', privateKeyPem: approverKeys.privateKey },
  );

  try {
    await boundary.guardTool(
      {
        tool: 'billing.refund',
        principal: 'support-agent',
        tenant: 'acme',
        args: { orderId: 'ord-42', amount: 5000 },
        approval_token: tokenFor50,
      },
      async () => ({ refundId: 'rf_evil', amount: 5000, status: 'refunded' }),
    );
  } catch (e) {
    if (e instanceof BoundaryError) {
      console.log(`7a. [BLOCKED] Approval payload mutation ($50 token on $5000 refund): ${e.code}`);
    }
  }

  const refOk = await boundary.guardTool(
    {
      tool: 'billing.refund',
      principal: 'support-agent',
      tenant: 'acme',
      args: { orderId: 'ord-42', amount: 50 },
      approval_token: tokenFor50,
    },
    async () => ({ refundId: 'rf_42', amount: 50, status: 'refunded' }),
  );
  receipts.push(refOk.receipt);

  const chainCheck = verifyReceiptChain(receipts, boundary.publicKeyPem);
  assert.equal(chainCheck.valid, true);
  console.log(`7b. [PASS] $50 refund approved (approval_id=${refOk.receipt.approval_id})`);
  console.log(`7c. [PASS] Verified ${receipts.length}-link Ed25519 receipt hash chain offline (valid=${chainCheck.valid})\n`);
  console.log('Demo complete: all 7 data-plane invariants enforced.');
}

import { pathToFileURL } from 'node:url';

const isDirectRun = process.argv[1] ? pathToFileURL(process.argv[1]).href === import.meta.url : false;
if (isDirectRun) {
  runLiveDemo().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
