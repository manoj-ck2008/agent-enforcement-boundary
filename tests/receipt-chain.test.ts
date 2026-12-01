import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  createBoundary,
  hashValue,
  verifyReceiptChain,
  type AuditEvent,
  type PolicyFile,
  type Receipt,
} from '../index.js';

const CHAIN_POLICY: PolicyFile = {
  policy_version: 'chain-v1',
  default_deny: true,
  on_error: 'deny',
  rules: [
    {
      id: 'read-customer',
      permit: true,
      principal: 'support-agent',
      operation: 'customer.search',
      transform: { max_rows: 10, allowed_fields: ['id', 'name'] },
      effects: 'READ',
    },
  ],
};

describe('tamper-evident receipt hash-chain and quiet/hookable telemetry (Slice 6)', () => {
  it('links sequential receipts with sequence numbers and prev_receipt_hash and verifies the chain offline', async () => {
    const boundary = createBoundary({ policy: CHAIN_POLICY });
    const receipts: Receipt[] = [];

    for (let i = 0; i < 3; i++) {
      const res = await boundary.guardTool(
        { tool: 'customer.search', principal: 'support-agent', tenant: 'acme', args: { i } },
        async () => ({ id: `c${i}`, name: `User ${i}`, ssn: 'secret' }),
      );
      receipts.push(res.receipt);
    }

    assert.equal(receipts[0].sequence, 0);
    assert.equal(receipts[0].prev_receipt_hash, null);
    assert.equal(receipts[1].sequence, 1);
    assert.equal(receipts[1].prev_receipt_hash, hashValue(receipts[0]));
    assert.equal(receipts[2].sequence, 2);
    assert.equal(receipts[2].prev_receipt_hash, hashValue(receipts[1]));

    const valid = verifyReceiptChain(receipts, boundary.publicKeyPem);
    assert.equal(valid.valid, true);

    // Deleting middle receipt breaks chain at index 1
    const deleted = verifyReceiptChain([receipts[0], receipts[2]], boundary.publicKeyPem);
    assert.equal(deleted.valid, false);
    assert.equal(deleted.brokenAtIndex, 1);

    // Reordering receipts breaks chain
    const reordered = verifyReceiptChain([receipts[0], receipts[2], receipts[1]], boundary.publicKeyPem);
    assert.equal(reordered.valid, false);
    assert.equal(reordered.brokenAtIndex, 1);

    // Tampering with an individual receipt payload breaks signature + chain
    const tampered = verifyReceiptChain(
      [receipts[0], { ...receipts[1], output_hash: 'ff'.repeat(32) }, receipts[2]],
      boundary.publicKeyPem,
    );
    assert.equal(tampered.valid, false);
    assert.equal(tampered.brokenAtIndex, 1);
  });

  it('defaults createBoundary() to silent stderr while invoking onAuditEvent hook', async () => {
    const stderrLines: string[] = [];
    const origErr = console.error;
    console.error = (...args: unknown[]) => {
      stderrLines.push(args.map(String).join(' '));
    };

    const events: AuditEvent[] = [];
    try {
      const boundary = createBoundary({
        policy: CHAIN_POLICY,
        onAuditEvent: (ev) => events.push(ev),
      });

      await boundary.guardTool(
        { tool: 'customer.search', principal: 'support-agent', tenant: 'acme' },
        async () => ({ id: '1', name: 'Ada' }),
      );

      await assert.rejects(() =>
        boundary.guardTool({ tool: 'customer.export', principal: 'support-agent', tenant: 'acme' }, async () => ({})),
      );
    } finally {
      console.error = origErr;
    }

    assert.equal(stderrLines.length, 0);
    assert.ok(events.some((e) => e.event === 'transition'));
    assert.ok(events.some((e) => e.event === 'denial'));
    assert.ok(events.some((e) => e.event === 'receipt'));
  });
});
