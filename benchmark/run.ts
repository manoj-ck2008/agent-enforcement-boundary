// Reproducible benchmarks (v1.0): policy / AST SQL transform / dot-path filter /
// receipt signing / full-request / concurrency + large dims. Quiet stderr output.
export async function runBenchmark(): Promise<void> {
  const { evaluate } = await import('../core/policy.js');
  const { narrowSelect, filterRows } = await import('../core/transform.js');
  const { generateEd25519, signReceipt, hashValue } = await import('../core/receipts.js');
  const { BoundaryEngine } = await import('../core/engine.js');
  type P = import('../core/types.js').PolicyFile;

  const policy: P = {
    policy_version: 'bench-v1.0',
    rules: [
      {
        id: 'r1',
        permit: true,
        principal: 'support-agent',
        operation: 'customer.search',
        when: { classification_lte: 'INTERNAL' },
        transform: {
          max_rows: 25,
          allowed_fields: ['id', 'name', 'status', 'profile.name'],
          allowed_filter_fields: ['status'],
        },
        effects: 'READ',
      },
    ],
  };

  const req = {
    action_id: 'b',
    principal: { type: 'agent' as const, id: 'support-agent', tenant: 'acme' },
    resource: 'customer',
    operation: 'customer.search',
    sql: "SELECT * FROM customers WHERE status = 'active' ORDER BY id DESC LIMIT 100;",
    classification: 'INTERNAL' as const,
  };

  const pct = (a: number[], p: number) => a[Math.min(a.length - 1, Math.floor((p / 100) * a.length))];

  async function measure(n: number, fn: () => void, warmup = 100) {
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

  const policyLat = await measure(2000, () => evaluate(policy, req));
  const xfLat = await measure(2000, () =>
    narrowSelect("SELECT * FROM customers WHERE status = 'active' ORDER BY id DESC LIMIT 100;", {
      allowed_fields: ['id', 'name', 'status'],
      allowed_filter_fields: ['status'],
      max_rows: 25,
      tenant_field: 'tenant',
      tenant_value: 'acme',
    }),
  );
  const filterLat = await measure(2000, () =>
    filterRows(
      [{ id: 1, name: 'a', status: 'x', ssn: 's', profile: { name: 'a', ssn: 's' } }],
      ['id', 'name', 'status', 'profile.name'],
    ),
  );
  const kp = generateEd25519();
  const unsigned = {
    receipt_version: '1' as const,
    action_id: 'b',
    principal: 'a',
    capability: 'c',
    resource: 'r',
    operation: 'o',
    policy_hash: 'h',
    input_hash: hashValue(1),
    effective_request_hash: hashValue(2),
    output_hash: hashValue(3),
    decision: 'ALLOW' as const,
    effect_status: 'READ_COMMITTED',
    timestamp: new Date().toISOString(),
    expires_at: new Date(Date.now() + 3600_000).toISOString(),
    runtime_identity: 'bench',
    kid: 'bench',
  };
  const receiptLat = await measure(500, () => signReceipt(unsigned, kp.privateKey));

  const eng = new BoundaryEngine({ policy, privateKeyPem: kp.privateKey, logLevel: 'silent' });
  let benchSeq = 0;
  const fullLat = await measure(500, () =>
    eng.execute({ ...req, action_id: `bench-${++benchSeq}` }, [{ id: 1, name: 'a', status: 'x', ssn: 's', profile: { name: 'a', ssn: 's' } }]),
  );

  const bigPolicy: P = {
    policy_version: 'bench-big',
    rules: [
      ...Array.from({ length: 299 }, (_, i) => ({
        id: `deny-${i}`,
        permit: false,
        principal: `nobody-${i}`,
        operation: `never.${i}`,
      })),
      {
        id: 'r-last',
        permit: true,
        principal: 'support-agent',
        operation: 'customer.search',
        when: { classification_lte: 'INTERNAL' as const },
        transform: { max_rows: 25, allowed_fields: ['id', 'name', 'status'] },
      },
    ],
  };
  const bigPolicyLat = await measure(500, () => evaluate(bigPolicy, req), 50);

  const bigRows = Array.from({ length: 2000 }, (_, i) => ({
    id: i,
    name: 'a',
    status: 'x',
    ssn: 's',
    profile: { name: 'n', ssn: 's' },
  }));
  const bigFilterLat = await measure(200, () => filterRows(bigRows, ['id', 'name', 'status', 'profile.name']), 10);

  const concStart = performance.now();
  await Promise.all(
    Array.from({ length: 50 }, (_, i) => Promise.resolve().then(() => eng.execute({ ...req, action_id: `conc-${i}` }, []))),
  );
  const concMs = performance.now() - concStart;
  const mem = process.memoryUsage();

  const report = {
    version: 'bench-v1.0',
    methodology: 'node:performance.now, 100 warmup (10-50 for large dims), logLevel=silent, sorted percentiles',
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
    gates: {
      policy_p99_lt_0_25ms: policyLat.p99 < 0.25,
      transform_p99_lt_0_50ms: xfLat.p99 < 0.50,
      full_p99_lt_3_00ms: fullLat.p99 < 3.0,
    },
  };

  console.log(JSON.stringify(report, null, 2));
}

import { pathToFileURL } from 'node:url';

const isDirectRun = process.argv[1] ? pathToFileURL(process.argv[1]).href === import.meta.url : false;
if (isDirectRun) {
  runBenchmark().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
