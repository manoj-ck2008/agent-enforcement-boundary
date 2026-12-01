import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  BoundaryError,
  createApprovalToken,
  createBoundary,
  generateEd25519,
  verifyApprovalToken,
  type PolicyFile,
} from '../index.js';

const APPROVAL_POLICY: PolicyFile = {
  policy_version: 'approval-v1',
  default_deny: true,
  on_error: 'deny',
  rules: [
    {
      id: 'refund-approval',
      permit: true,
      principal: 'support-agent',
      operation: 'billing.refund',
      require_approval: true,
      transform: { max_rows: 1, allowed_fields: ['refundId', 'amount', 'status'] },
      effects: 'PAY',
    },
  ],
};

describe('cryptographic human-in-the-loop approval tokens I5 (Slice 5)', () => {
  it('blocks require_approval rule when no approval_token is presented', async () => {
    const boundary = createBoundary({ policy: APPROVAL_POLICY });
    let calls = 0;

    await assert.rejects(
      () =>
        boundary.guardTool(
          { tool: 'billing.refund', principal: 'support-agent', tenant: 'acme', args: { amount: 50 } },
          async () => {
            calls++;
            return { refundId: 'r1', amount: 50, status: 'ok' };
          },
        ),
      (err: unknown) => err instanceof BoundaryError && err.code === 'AuthorizationDenied',
    );
    assert.equal(calls, 0);
  });

  it('allows execution once with valid Ed25519 ApprovalToken bound to exact args and records approval_id on receipt', async () => {
    const boundaryKeys = generateEd25519('boundary-k1');
    const approverKeys = generateEd25519('human-approver-k1');

    const boundary = createBoundary({
      policy: APPROVAL_POLICY,
      privateKeyPem: boundaryKeys.privateKey,
      publicKeyPem: boundaryKeys.publicKey,
      approvalPublicKeyPem: approverKeys.publicKey,
    });

    const token = createApprovalToken(
      {
        action_id: 'req-1',
        principal: { type: 'agent', id: 'support-agent', tenant: 'acme' },
        resource: 'mcp-tool',
        operation: 'billing.refund',
        args: { orderId: 'ord-55', amount: 50 },
      },
      APPROVAL_POLICY,
      {
        approver: 'lead@acme.com',
        privateKeyPem: approverKeys.privateKey,
        kid: approverKeys.kid,
      },
    );

    let calls = 0;
    const res = await boundary.guardTool(
      {
        tool: 'billing.refund',
        principal: 'support-agent',
        tenant: 'acme',
        args: { orderId: 'ord-55', amount: 50 },
        approval_token: token,
      },
      async () => {
        calls++;
        return { refundId: 'rf_55', amount: 50, status: 'refunded', internal_note: 'ok' };
      },
    );

    assert.equal(calls, 1);
    assert.deepEqual(res.data, { refundId: 'rf_55', amount: 50, status: 'refunded' });
    assert.equal(res.receipt.approval_id, token.approval_id);
    assert.equal(boundary.verifyReceipt(res.receipt), true);
  });

  it('rejects ApprovalToken when agent mutates arguments ($50 approved -> $5000 executed)', async () => {
    const boundaryKeys = generateEd25519('boundary-k1');
    const approverKeys = generateEd25519('human-approver-k1');

    const boundary = createBoundary({
      policy: APPROVAL_POLICY,
      privateKeyPem: boundaryKeys.privateKey,
      publicKeyPem: boundaryKeys.publicKey,
      approvalPublicKeyPem: approverKeys.publicKey,
    });

    const tokenFor50 = createApprovalToken(
      {
        action_id: 'req-2',
        principal: { type: 'agent', id: 'support-agent', tenant: 'acme' },
        resource: 'mcp-tool',
        operation: 'billing.refund',
        args: { orderId: 'ord-99', amount: 50 },
      },
      APPROVAL_POLICY,
      { approver: 'lead@acme.com', privateKeyPem: approverKeys.privateKey },
    );

    let calls = 0;
    await assert.rejects(
      () =>
        boundary.guardTool(
          {
            tool: 'billing.refund',
            principal: 'support-agent',
            tenant: 'acme',
            args: { orderId: 'ord-99', amount: 5000 },
            approval_token: tokenFor50,
          },
          async () => {
            calls++;
            return { refundId: 'rf_evil', amount: 5000, status: 'refunded' };
          },
        ),
      (err: unknown) => err instanceof BoundaryError && err.code === 'AuthorizationDenied',
    );
    assert.equal(calls, 0);
  });

  it('rejects replay of single-use approval_id and expired tokens', async () => {
    const boundaryKeys = generateEd25519('boundary-k1');
    const approverKeys = generateEd25519('human-approver-k1');

    const boundary = createBoundary({
      policy: APPROVAL_POLICY,
      privateKeyPem: boundaryKeys.privateKey,
      publicKeyPem: boundaryKeys.publicKey,
      approvalPublicKeyPem: approverKeys.publicKey,
    });

    const token = createApprovalToken(
      {
        action_id: 'req-3',
        principal: { type: 'agent', id: 'support-agent', tenant: 'acme' },
        resource: 'mcp-tool',
        operation: 'billing.refund',
        args: { orderId: 'ord-77', amount: 20 },
      },
      APPROVAL_POLICY,
      { approver: 'lead@acme.com', privateKeyPem: approverKeys.privateKey },
    );

    await boundary.guardTool(
      {
        tool: 'billing.refund',
        principal: 'support-agent',
        tenant: 'acme',
        idempotency_key: 'refund-77-a',
        args: { orderId: 'ord-77', amount: 20 },
        approval_token: token,
      },
      async () => ({ refundId: 'rf_77', amount: 20, status: 'refunded' }),
    );

    // Reusing the same approval_token with a fresh idempotency_key must fail
    await assert.rejects(
      () =>
        boundary.guardTool(
          {
            tool: 'billing.refund',
            principal: 'support-agent',
            tenant: 'acme',
            idempotency_key: 'refund-77-b',
            args: { orderId: 'ord-77', amount: 20 },
            approval_token: token,
          },
          async () => ({ refundId: 'rf_77b', amount: 20, status: 'refunded' }),
        ),
      (err: unknown) => err instanceof BoundaryError && err.code === 'AuthorizationDenied',
    );

    // Expired token check
    const expired = createApprovalToken(
      {
        action_id: 'req-4',
        principal: { type: 'agent', id: 'support-agent', tenant: 'acme' },
        resource: 'mcp-tool',
        operation: 'billing.refund',
        args: { orderId: 'ord-88', amount: 20 },
      },
      APPROVAL_POLICY,
      { approver: 'lead@acme.com', privateKeyPem: approverKeys.privateKey, ttlSeconds: -10 },
    );

    const check = verifyApprovalToken(
      expired,
      {
        action_id: 'req-4',
        principal: { type: 'agent', id: 'support-agent', tenant: 'acme' },
        resource: 'mcp-tool',
        operation: 'billing.refund',
        args: { orderId: 'ord-88', amount: 20 },
      },
      '',
      approverKeys.publicKey,
    );
    assert.equal(check.ok, false);
  });
});
