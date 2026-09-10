// Reproducible benchmarks (v0.3): policy / transform / filter / receipt / full-request /
// concurrency + large-policy + large-response. Methodology: docs/benchmarks/METHODOLOGY.md.
export async function runBenchmark(): Promise<void> {
  const { evaluate } = await import('../core/policy.js');
  const { narrowSelect, filterRows } = await import('../core/transform.js');
  const { generateEd25519, signReceipt, hashValue } = await import('../core/receipts.js');
  const { BoundaryEngine } = await import('../core/engine.js');
  type P = import('../core/types.js').PolicyFile;
  const policy: P = {
    policy_version: 'bench-v2', rules: [
      { id: 'r1', permit: true, principal: 'support-agent', operation: 'customer.search', when: { classification_lte: 'INTERNAL' }, transform: { max_rows: 25, allowed_fields: ['id', 'name', 'status'] } },
    ],
  };
  const req = { action_id: 'b', principal: { type: 'agent', id: 'support-agent', tenant: 'acme' }, purpose: undefined, resource: 'customer', operation: 'customer.search', sql: 'SELECT * FROM customers;', classification: 'INTERNAL' as const };
  const pct = (a: number[], p: number) => a[Math.min(a.length - 1, Math.floor((p / 100) * a.length))];

  async function measure(n: number, fn: () => void, warmup = 100): Promise<{ p50: number; p95: number; p99: number; mean: number; max: number }> {
    for (let i = 0; i < warmup; i++) fn();
    const ds: number[] = [];
    for (let i = 0; i < n; i++) {
      const t = performance.now();
      fn();
      ds.push(performance.now() - t);
    }
    ds.sort((a, b) => a - b);
    const mean = ds.reduce((a, b) => a + b, 0) / ds.length;
    return { p50: pct(ds, 50), p95: pct(ds, 95), p99: pct(ds, 99), mean, max: ds[ds.length - 1] };
  }

  const policyLat = await measure(2000, () => evaluate(policy, req as never));
  const xfLat = await measure(2000, () => narrowSelect('SELECT * FROM customers;', { allowed_fields: ['id', 'name', 'status'], max_rows: 25, tenant_field: 'tenant', tenant_value: 'acme' }));
  const filterLat = await measure(2000, () => filterRows([{ id: 1, name: 'a', status: 'x', ssn: 's', tenant: 'acme' }], ['id', 'name', 'status']));
  const kp = generateEd25519();
  const unsigned = { receipt_version: '1' as const, action_id: 'b', principal: 'a', capability: 'c', resource: 'r', operation: 'o', policy_hash: 'h', input_hash: hashValue(1), effective_request_hash: hashValue(2), output_hash: hashValue(3), decision: 'ALLOW' as const, effect_status: 'READ_COMMITTED', timestamp: new Date().toISOString(), expires_at: new Date(Date.now() + 3600_000).toISOString(), runtime_identity: 'bench', kid: 'bench' };
  const receiptLat = await measure(500, () => signReceipt(unsigned, kp.privateKey));
  const eng = new BoundaryEngine({ policy, privateKeyPem: kp.privateKey });
  let benchSeq = 0;
  const fullLat = await measure(500, () => eng.execute({ ...req, action_id: `bench-${++benchSeq}`, purpose: undefined } as never, [{ id: 1, name: 'a', status: 'x', ssn: 's' }]));
  // large policy: 300 rules, match on last (worst-case scan)
  const bigPolicy: P = {
    policy_version: 'bench-big', rules: [
      ...Array.from({ length: 299 }, (_, i) => ({ id: `deny-${i}`, permit: false, principal: `nobody-${i}`, operation: `never.${i}` })),
      { id: 'r-last', permit: true, principal: 'support-agent', operation: 'customer.search', when: { classification_lte: 'INTERNAL' as const }, transform: { max_rows: 25, allowed_fields: ['id', 'name', 'status'] } },
    ],
  };
  const bigPolicyLat = await measure(500, () => evaluate(bigPolicy, req as never), 50);
  // large response: 2000 nested rows through the recursive filter
  const bigRows = Array.from({ length: 2000 }, (_, i) => ({ id: i, name: 'a', status: 'x', ssn: 's', profile: { nick: 'n', ssn: 's' } }));
  const bigFilterLat = await measure(200, () => filterRows(bigRows, ['id', 'name', 'status']), 10);
  // concurrency smoke: 50 parallel full-request executions
  const concStart = performance.now();
  await Promise.all(Array.from({ length: 50 }, (_, i) => Promise.resolve().then(() => eng.execute({ ...req, action_id: `conc-${i}` } as never, []))));
  const concMs = performance.now() - concStart;
  const mem = process.memoryUsage();

  console.log(JSON.stringify({
    version: 'bench-v0.3',
    methodology: 'node:performance.now, 100 warmup (10-50 for large dims), localhost, sorted percentiles; see docs/benchmarks/METHODOLOGY.md',
    environment: { node: process.version, platform: process.platform, commit: process.env.GIT_COMMIT ?? 'working-tree' },
    policy_evaluation_ms: policyLat,
    query_transform_ms: xfLat,
    response_filter_ms: filterLat,
    receipt_sign_ms: receiptLat,
    full_request_ms: fullLat,
    large_policy_300_rules_ms: bigPolicyLat,
    large_response_2000_rows_ms: bigFilterLat,
    concurrency_50x_ms: concMs,
    memory_bytes: { rss: mem.rss, heapUsed: mem.heapUsed },
    note: 'Targets (CI gate): policy p99 < 1ms, transform p99 < 1ms, full p99 < 5ms on reference runner. Regressions >20% fail CI (see docs/benchmarks/REGRESSION_GATE.md).',
  }, null, 2));
}

if (import.meta.url.endsWith('run.js')) {
  runBenchmark().catch((e) => { console.error(e); process.exit(1); });
}
