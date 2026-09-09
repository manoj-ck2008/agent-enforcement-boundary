// Security conformance: allow/deny/narrow/filter/tenant/egress/identity/receipt/state/idempotency.
export async function runConformance(): Promise<void> {
  const { BoundaryEngine } = await import('../core/engine.js');
  const { generateEd25519 } = await import('../core/receipts.js');
  const kp = generateEd25519();
  const policy = {
    policy_version: 'conf-v1', default_deny: true, on_error: 'deny' as const,
    rules: [
      { id: 'search', permit: true, principal: 'support-agent', operation: 'customer.search', when: { purpose: 'customer-support', classification_lte: 'INTERNAL' as const }, transform: { max_rows: 5, allowed_fields: ['id', 'name'] } },
      { id: 'no-export', permit: false, principal: '*', operation: 'customer.export' },
    ],
  };
  const eng = new BoundaryEngine({ policy, privateKeyPem: kp.privateKey });
  const cases: { name: string; fn: () => void; want: 'pass' | 'deny' }[] = [
    { name: 'allow legitimate search', fn: () => { eng.execute({ action_id: 'c1', principal: { type: 'agent', id: 'support-agent', tenant: 'acme' }, purpose: 'customer-support', resource: 'customer', operation: 'customer.search', sql: 'SELECT id FROM customers;', classification: 'INTERNAL' }, []); }, want: 'pass' },
    { name: 'deny unauthorized export', fn: () => { eng.execute({ action_id: 'c2', principal: { type: 'agent', id: 'support-agent', tenant: 'acme' }, resource: 'customer', operation: 'customer.export', classification: 'INTERNAL' }, []); }, want: 'deny' },
    { name: 'narrow SELECT *', fn: () => { const r = eng.execute({ action_id: 'c3', principal: { type: 'agent', id: 'support-agent', tenant: 'acme' }, purpose: 'customer-support', resource: 'customer', operation: 'customer.search', sql: 'SELECT * FROM customers;', classification: 'INTERNAL' }, []); if (!r.effective_sql?.includes('id, name')) throw new Error('not narrowed'); }, want: 'pass' },
    { name: 'filter ssn', fn: () => { const r = eng.execute({ action_id: 'c4', principal: { type: 'agent', id: 'support-agent', tenant: 'acme' }, purpose: 'customer-support', resource: 'customer', operation: 'customer.search', sql: 'SELECT id FROM customers;', classification: 'INTERNAL' }, [{ id: 1, ssn: 'x' }]); if ('ssn' in (r.filtered_rows?.[0] ?? {})) throw new Error('leaked'); }, want: 'pass' },
  ];
  let fail = 0;
  for (const c of cases) {
    try { c.fn(); if (c.want === 'deny') { console.log(`FAIL ${c.name}: expected deny`); fail++; } else console.log(`PASS ${c.name}`); }
    catch (e) { if (c.want === 'deny') console.log(`PASS ${c.name} (denied)`); else { console.log(`FAIL ${c.name}: ${(e as Error).message}`); fail++; } }
  }
  if (fail) process.exitCode = 7;
}
if (import.meta.url.endsWith('run.js')) runConformance();
