// Reproducible micro-benchmarks. Publishes methodology + raw numbers to stdout (JSON).
export async function runBenchmark(): Promise<void> {
  const { evaluate } = await import('../core/policy.js');
  const { narrowSelect } = await import('../core/transform.js');
  const { generateEd25519, signReceipt, hashValue } = await import('../core/receipts.js');
  type P = import('../core/types.js').PolicyFile;
  const policy: P = {
    policy_version: 'bench-v1', rules: [
      { id: 'r1', permit: true, principal: 'support-agent', operation: 'customer.search', when: { classification_lte: 'INTERNAL' }, transform: { max_rows: 25, allowed_fields: ['id', 'name', 'status'] } },
    ],
  };
  const req = { action_id: 'b', principal: { type: 'agent', id: 'support-agent', tenant: 'acme' }, resource: 'customer', operation: 'customer.search', classification: 'INTERNAL' as const };
  const pct = (a: number[], p: number) => a[Math.min(a.length - 1, Math.floor((p / 100) * a.length))];

  async function measure(n: number, fn: () => void): Promise<{ p50: number; p95: number; p99: number }> {
    const ds: number[] = [];
    for (let i = 0; i < n; i++) {
      const t = performance.now();
      fn();
      ds.push(performance.now() - t);
    }
    ds.sort((a, b) => a - b);
    return { p50: pct(ds, 50), p95: pct(ds, 95), p99: pct(ds, 99) };
  }

  const policyLat = await measure(2000, () => evaluate(policy, req as never));
  const xfLat = await measure(2000, () => narrowSelect('SELECT * FROM customers;', { allowed_fields: ['id', 'name', 'status'], max_rows: 25, tenant_field: 'tenant', tenant_value: 'acme' }));
  const kp = generateEd25519();
  const unsigned = { receipt_version: '1' as const, action_id: 'b', principal: 'a', capability: 'c', resource: 'r', operation: 'o', policy_hash: 'h', input_hash: hashValue(1), effective_request_hash: hashValue(2), output_hash: hashValue(3), decision: 'ALLOW' as const, effect_status: 'READ_COMMITTED', timestamp: new Date().toISOString(), runtime_identity: 'bench', kid: 'bench' };
  const receiptLat = await measure(500, () => signReceipt(unsigned, kp.privateKey));

  console.log(JSON.stringify({
    methodology: 'node:performance.now, localhost, Node ' + process.version + ', n=2000/500, no warmup exclusion',
    environment: { node: process.version, platform: process.platform },
    policy_evaluation_ms: policyLat, query_transform_ms: xfLat, receipt_sign_ms: receiptLat,
    note: 'Targets: policy sub-ms to low-ms. Replace with measured CI baselines; do not claim until reproduced.',
  }, null, 2));
}

if (import.meta.url.endsWith('run.js')) {
  runBenchmark().catch((e) => { console.error(e); process.exit(1); });
}
