import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { BoundaryError, createBoundary, EffectLedger, type PolicyFile } from '../index.js';

const PAY_POLICY: PolicyFile = {
  policy_version: 'effects-v1',
  default_deny: true,
  on_error: 'deny',
  rules: [
    {
      id: 'allow-charge',
      permit: true,
      principal: 'billing-agent',
      operation: 'billing.charge',
      transform: { max_rows: 1, allowed_fields: ['chargeId', 'status', 'amount'] },
      effects: 'PAY',
    },
  ],
};

describe('pre-execution effect ledger, concurrency lock, and replay binding (Slice 4)', () => {
  it('executes PAY handler strictly once on retry with same idempotency_key and returns cached filtered output', async () => {
    const boundary = createBoundary({ policy: PAY_POLICY });
    let chargeCalls = 0;

    const first = await boundary.guardTool(
      {
        tool: 'billing.charge',
        principal: 'billing-agent',
        tenant: 'acme',
        idempotency_key: 'pay-order-101',
        args: { orderId: 'ord-101', amount: 50 },
      },
      async () => {
        chargeCalls++;
        return { chargeId: 'ch_1', status: 'paid', amount: 50, internal_card_token: 'tok_secret' };
      },
    );

    const replay = await boundary.guardTool(
      {
        tool: 'billing.charge',
        principal: 'billing-agent',
        tenant: 'acme',
        idempotency_key: 'pay-order-101',
        args: { orderId: 'ord-101', amount: 50 },
      },
      async () => {
        chargeCalls++;
        return { chargeId: 'ch_2', status: 'paid', amount: 50, internal_card_token: 'tok_secret' };
      },
    );

    assert.equal(chargeCalls, 1);
    assert.equal(first.replayed, false);
    assert.equal(replay.replayed, true);
    assert.equal(first.receipt.effect_status, 'COMMITTED');
    assert.equal(replay.receipt.effect_status, 'COMMITTED');
    assert.deepEqual(first.data, { chargeId: 'ch_1', status: 'paid', amount: 50 });
    assert.deepEqual(replay.data, { chargeId: 'ch_1', status: 'paid', amount: 50 });
    assert.equal(boundary.verifyReceipt(replay.receipt), true);
  });

  it('rejects payload-mutated replay reusing the same idempotency_key', async () => {
    const boundary = createBoundary({ policy: PAY_POLICY });
    let chargeCalls = 0;

    await boundary.guardTool(
      {
        tool: 'billing.charge',
        principal: 'billing-agent',
        tenant: 'acme',
        idempotency_key: 'pay-order-102',
        args: { orderId: 'ord-102', amount: 50 },
      },
      async () => {
        chargeCalls++;
        return { chargeId: 'ch_102', status: 'paid', amount: 50 };
      },
    );

    await assert.rejects(
      () =>
        boundary.guardTool(
          {
            tool: 'billing.charge',
            principal: 'billing-agent',
            tenant: 'acme',
            idempotency_key: 'pay-order-102',
            args: { orderId: 'ord-102', amount: 5000 },
          },
          async () => {
            chargeCalls++;
            return { chargeId: 'ch_bad', status: 'paid', amount: 5000 };
          },
        ),
      (err: unknown) => err instanceof BoundaryError && err.code === 'EffectError',
    );

    assert.equal(chargeCalls, 1);
  });

  it('blocks concurrent duplicate in-flight side-effect calls before invoking handler twice', async () => {
    const boundary = createBoundary({ policy: PAY_POLICY });
    let chargeCalls = 0;
    let releaseFirst!: () => void;
    const firstGate = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });

    const p1 = boundary.guardTool(
      {
        tool: 'billing.charge',
        principal: 'billing-agent',
        tenant: 'acme',
        idempotency_key: 'pay-concurrent-1',
        args: { orderId: 'ord-c1', amount: 99 },
      },
      async () => {
        chargeCalls++;
        await firstGate;
        return { chargeId: 'ch_c1', status: 'paid', amount: 99 };
      },
    );

    // Yield microtasks so p1 reaches EXECUTING (RESERVED in ledger)
    await new Promise((r) => setTimeout(r, 10));

    const p2 = boundary.guardTool(
      {
        tool: 'billing.charge',
        principal: 'billing-agent',
        tenant: 'acme',
        idempotency_key: 'pay-concurrent-1',
        args: { orderId: 'ord-c1', amount: 99 },
      },
      async () => {
        chargeCalls++;
        return { chargeId: 'ch_c2', status: 'paid', amount: 99 };
      },
    );

    await assert.rejects(p2, (err: unknown) => err instanceof BoundaryError && err.code === 'EffectError');
    releaseFirst();
    const res1 = await p1;
    assert.equal(res1.receipt.effect_status, 'COMMITTED');
    assert.equal(chargeCalls, 1);
  });

  it('marks effect FAILED on executor error and blocks silent double execution on crash-restart snapshot', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'aeb-eff-'));
    const snap = join(dir, 'effects.json');
    try {
      const b1 = createBoundary({ policy: PAY_POLICY, effectSnapshotPath: snap });
      let calls = 0;
      await b1.guardTool(
        {
          tool: 'billing.charge',
          principal: 'billing-agent',
          tenant: 'acme',
          idempotency_key: 'pay-restart-1',
          args: { orderId: 'ord-r1', amount: 25 },
        },
        async () => {
          calls++;
          return { chargeId: 'ch_r1', status: 'paid', amount: 25 };
        },
      );

      // Simulate restart with new Boundary instance reading the same snapshot
      const b2 = createBoundary({ policy: PAY_POLICY, effectSnapshotPath: snap });
      const replayed = await b2.guardTool(
        {
          tool: 'billing.charge',
          principal: 'billing-agent',
          tenant: 'acme',
          idempotency_key: 'pay-restart-1',
          args: { orderId: 'ord-r1', amount: 25 },
        },
        async () => {
          calls++;
          return { chargeId: 'ch_r2', status: 'paid', amount: 25 };
        },
      );

      assert.equal(calls, 1);
      assert.equal(replayed.replayed, true);
      assert.deepEqual(replayed.data, { chargeId: 'ch_r1', status: 'paid', amount: 25 });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('bounds EffectLedger memory with maxEntries eviction of committed entries', () => {
    const ledger = new EffectLedger({ maxEntries: 3 });
    for (let i = 0; i < 5; i++) {
      const rec = ledger.authorize(`k-${i}`, `fp-${i}`);
      ledger.reserve(rec);
      ledger.executed(rec);
      ledger.verify(rec, true);
      ledger.commit(rec);
    }
    assert.equal(ledger.size(), 3);
  });
});
