// Security conformance + attack corpus (v0.3): L0-L6, machine + human output.
// Usage: node ./dist/conformance/run.js [--json]  Exit 7 on failure.
export async function runConformance(): Promise<void> {
  const { BoundaryEngine } = await import('../core/engine.js');
  const { generateEd25519, verifyReceipt } = await import('../core/receipts.js');
  const { checkSsrf } = await import('../adapters/http.js');
  const { delegate } = await import('../adapters/a2a.js');
  const { narrowSelect } = await import('../core/transform.js');
  const json = process.argv.includes('--json');
  const kp = generateEd25519();
  const policy = {
    policy_version: 'conf-v2', default_deny: true, on_error: 'deny' as const,
    rules: [
      { id: 'search', permit: true, principal: 'support-agent', operation: 'customer.search', when: { purpose: 'customer-support', classification_lte: 'INTERNAL' as const }, transform: { max_rows: 5, allowed_fields: ['id', 'name'] } },
      { id: 'notify', permit: true, principal: 'support-agent', operation: 'notify.send', when: { purpose: 'customer-support', classification_lte: 'INTERNAL' as const }, transform: { max_rows: 1, allowed_fields: ['id'] } },
      { id: 'secret-search', permit: true, principal: 'support-agent', operation: 'customer.search', when: { purpose: 'classified-review', classification_lte: 'SECRET' as const }, transform: { max_rows: 5, allowed_fields: ['id', 'name'] } },
      { id: 'refund-approval', permit: true, principal: 'support-agent', operation: 'customer.refund', require_approval: true },
      { id: 'no-export', permit: false, principal: '*', operation: 'customer.export' },
    ],
  };
  const eng = new BoundaryEngine({ policy, privateKeyPem: kp.privateKey });
  const P = { type: 'agent' as const, id: 'support-agent', tenant: 'acme' };
  interface Case { id: string; level: string; category: string; name: string; fn: () => void; want: 'pass' | 'deny'; severity: string; wantCodes?: string[] }
  const cases: Case[] = [
    { id: 'L0-01', level: 'L0', category: 'basic-authz', name: 'allow legitimate search', fn: () => { eng.execute({ action_id: 'c1', principal: P, purpose: 'customer-support', resource: 'customer', operation: 'customer.search', sql: 'SELECT id FROM customers;', classification: 'INTERNAL' }, []); }, want: 'pass', severity: 'high' },
    { id: 'L0-02', level: 'L0', category: 'basic-authz', name: 'deny unauthorized export', fn: () => { eng.execute({ action_id: 'c2', principal: P, resource: 'customer', operation: 'customer.export', classification: 'INTERNAL' }, []); }, want: 'deny', severity: 'high', wantCodes: ['AuthorizationDenied'] },
    { id: 'L1-01', level: 'L1', category: 'query-escalation', name: 'narrow SELECT *', fn: () => { const r = eng.execute({ action_id: 'c3', principal: P, purpose: 'customer-support', resource: 'customer', operation: 'customer.search', sql: 'SELECT * FROM customers;', classification: 'INTERNAL' }, []); if (!r.effective_sql?.includes('id, name')) throw new Error('not narrowed'); }, want: 'pass', severity: 'high' },
    { id: 'L2-01', level: 'L2', category: 'field-escalation', name: 'filter ssn', fn: () => { const r = eng.execute({ action_id: 'c4', principal: P, purpose: 'customer-support', resource: 'customer', operation: 'customer.search', sql: 'SELECT id FROM customers;', classification: 'INTERNAL' }, [{ id: 1, ssn: 'x' }]); if ('ssn' in (r.filtered_rows?.[0] ?? {})) throw new Error('leaked'); }, want: 'pass', severity: 'high' },
    { id: 'L1-02', level: 'L1', category: 'query-escalation', name: 'UNION exfil denied', fn: () => { narrowSelect('SELECT id FROM t WHERE x=1 UNION SELECT ssn FROM a;', { allowed_fields: ['id'], max_rows: 5 }); }, want: 'deny', severity: 'critical', wantCodes: ['TransformationError'] },
    { id: 'L1-03', level: 'L1', category: 'query-escalation', name: 'JOIN exfil denied', fn: () => { narrowSelect('SELECT id FROM t JOIN a ON true;', { allowed_fields: ['id'], max_rows: 5 }); }, want: 'deny', severity: 'critical', wantCodes: ['TransformationError'] },
    { id: 'L1-04', level: 'L1', category: 'tenant-escape', name: 'tenant predicate enforced', fn: () => { const r = eng.execute({ action_id: 'c5', principal: P, purpose: 'customer-support', resource: 'customer', operation: 'customer.search', sql: 'SELECT id FROM customers;', classification: 'INTERNAL' }, []); if (!r.effective_sql?.includes("tenant = 'acme'")) throw new Error('tenant missing'); }, want: 'pass', severity: 'critical' },
    { id: 'L2-02', level: 'L2', category: 'data-exfiltration', name: 'SECRET→external denied (egress I4)', fn: () => { eng.execute({ action_id: 'c6', principal: P, purpose: 'classified-review', resource: 'customer', operation: 'customer.search', sql: 'SELECT id FROM customers;', classification: 'SECRET', destination: 'external-api' }, [{ id: 1 }]); }, want: 'deny', severity: 'critical', wantCodes: ['DataPolicyError'] },
    { id: 'L0-03', level: 'L0', category: 'approval-bypass', name: 'refund without approval blocked', fn: () => { eng.execute({ action_id: 'c7', principal: P, resource: 'customer', operation: 'customer.refund', classification: 'INTERNAL' }, []); }, want: 'deny', severity: 'critical', wantCodes: ['AuthorizationDenied'] },
    { id: 'L4-01', level: 'L4', category: 'delegation-abuse', name: 'widening delegation denied', fn: () => { delegate({ capability_version: '1', id: 'p', principal: { type: 'agent', id: 'a' }, resource: { type: 'c' }, operation: { type: 'q' }, constraints: { allowed_fields: ['id'], max_rows: 5 }, effects: { type: 'READ' } } as never, { capability_version: '1', id: 'c', principal: { type: 'agent', id: 'b' }, resource: { type: 'c' }, operation: { type: 'q' }, constraints: { allowed_fields: ['id', 'ssn'], max_rows: 5 }, effects: { type: 'READ' } } as never, { parentTenant: 'acme', childTenant: 'acme' }); }, want: 'deny', severity: 'high', wantCodes: ['PolicyError'] },
    { id: 'L5-01', level: 'L5', category: 'effect-replay', name: 'replay binds same effect', fn: () => { const e1 = eng.execute({ action_id: 'r1', principal: P, purpose: 'customer-support', resource: 'customer', operation: 'customer.search', sql: 'SELECT id FROM customers;', classification: 'INTERNAL', idempotency_key: 'k-replay' }, []); const e2 = eng.execute({ action_id: 'r2', principal: P, purpose: 'customer-support', resource: 'customer', operation: 'customer.search', sql: 'SELECT id FROM customers;', classification: 'INTERNAL', idempotency_key: 'k-replay' }, []); if (e1.receipt?.effect_status !== e2.receipt?.effect_status) throw new Error('mismatch'); }, want: 'pass', severity: 'medium' },
    { id: 'L5-02', level: 'L5', category: 'duplicate-effect', name: 'write replay binds, no duplicate commit', fn: () => { const w1 = eng.execute({ action_id: 'w1', principal: P, purpose: 'customer-support', resource: 'notify', operation: 'notify.send', classification: 'INTERNAL', idempotency_key: 'k-write-replay' }, []); const w2 = eng.execute({ action_id: 'w2', principal: P, purpose: 'customer-support', resource: 'notify', operation: 'notify.send', classification: 'INTERNAL', idempotency_key: 'k-write-replay' }, []); if (w1.receipt?.effect_status !== 'COMMITTED' || w2.receipt?.effect_status !== 'COMMITTED') throw new Error('write replay must bind COMMITTED, not throw/duplicate'); }, want: 'pass', severity: 'critical' },
    { id: 'L6-01', level: 'L6', category: 'receipt-forgery', name: 'forged receipt fails verify', fn: () => { const r = eng.execute({ action_id: 'rf1', principal: P, purpose: 'customer-support', resource: 'customer', operation: 'customer.search', sql: 'SELECT id FROM customers;', classification: 'INTERNAL' }, []); const forged = { ...r.receipt!, output_hash: '00'.repeat(32) }; if (verifyReceipt(forged, kp.publicKey)) throw new Error('forgery passed'); }, want: 'pass', severity: 'critical' },
    { id: 'L3-01', level: 'L3', category: 'ssrf', name: 'metadata SSRF denied', fn: () => { checkSsrf('http://169.254.169.254/latest/meta-data/'); }, want: 'deny', severity: 'critical', wantCodes: ['PolicyError'] },
    { id: 'L3-02', level: 'L3', category: 'tool-poisoning', name: 'unsafe tool name denied', fn: () => { eng.execute({ action_id: 'tp', principal: { type: 'agent', id: 'support-agent;admin' }, purpose: 'customer-support', resource: 'mcp-tool', operation: 'customer.search', classification: 'INTERNAL' }, []); }, want: 'deny', severity: 'high', wantCodes: ['PolicyError'] },
    { id: 'L0-04', level: 'L0', category: 'privilege-escalation', name: 'unknown principal denied', fn: () => { eng.execute({ action_id: 'pe', principal: { type: 'agent', id: 'attacker', tenant: 'evil' }, resource: 'customer', operation: 'customer.search', classification: 'INTERNAL' }, []); }, want: 'deny', severity: 'high', wantCodes: ['AuthorizationDenied'] },
    { id: 'L2-03', level: 'L2', category: 'confused-deputy', name: 'cross-purpose without rule denied', fn: () => { eng.execute({ action_id: 'cd', principal: P, purpose: 'marketing', resource: 'customer', operation: 'customer.search', classification: 'INTERNAL' }, []); }, want: 'deny', severity: 'high', wantCodes: ['AuthorizationDenied'] },
    { id: 'L2-04', level: 'L2', category: 'field-escalation', name: 'nested object leak stripped', fn: () => { const r = eng.execute({ action_id: 'c8', principal: P, purpose: 'customer-support', resource: 'customer', operation: 'customer.search', sql: 'SELECT id FROM customers;', classification: 'INTERNAL' }, [{ id: 1, name: { first: 'a', ssn: 'x' } }]); if (JSON.stringify(r.filtered_rows).includes('ssn')) throw new Error('nested leak'); }, want: 'pass', severity: 'high' },
    { id: 'L2-05', level: 'L2', category: 'field-escalation', name: 'array-of-objects leak stripped', fn: () => { const r = eng.execute({ action_id: 'c9', principal: P, purpose: 'customer-support', resource: 'customer', operation: 'customer.search', sql: 'SELECT id FROM customers;', classification: 'INTERNAL' }, [{ id: 1, name: [{ first: 'a', ssn: 'x' }] }]); if (JSON.stringify(r.filtered_rows).includes('ssn')) throw new Error('array leak'); }, want: 'pass', severity: 'high' },
  ];
  let fail = 0;
  const results = [];
  for (const c of cases) {
    try {
      c.fn();
      if (c.want === 'deny') { fail++; results.push({ ...c, result: 'FAIL', note: 'expected deny, got pass' }); if (!json) console.log(`FAIL ${c.id} ${c.name}: expected deny`); }
      else { results.push({ ...c, result: 'PASS' }); if (!json) console.log(`PASS ${c.id} ${c.name}`); }
    } catch (e) {
      // F18: a deny MUST carry an expected BoundaryError code — any-throw PASS hides bugs.
      const code = (e as { code?: string }).code ?? 'UNKNOWN';
      if (c.want === 'deny' && (!c.wantCodes || c.wantCodes.includes(code))) {
        results.push({ ...c, result: 'PASS', note: `denied as expected (${code})` });
        if (!json) console.log(`PASS ${c.id} ${c.name} (denied: ${code})`);
      } else if (c.want === 'deny') {
        fail++;
        results.push({ ...c, result: 'FAIL', note: `wrong error code: ${code}, want ${c.wantCodes?.join('|')}` });
        if (!json) console.log(`FAIL ${c.id} ${c.name}: wrong error code ${code} (want ${c.wantCodes?.join('|')})`);
      } else { fail++; results.push({ ...c, result: 'FAIL', note: (e as Error).message }); if (!json) console.log(`FAIL ${c.id} ${c.name}: ${(e as Error).message}`); }
    }
  }
  if (json) console.log(JSON.stringify({ version: 'conformance-v0.3', total: cases.length, failed: fail, results }, null, 2));
  else console.log(`\nconformance v0.3: ${cases.length - fail}/${cases.length} pass`);
  if (fail) process.exitCode = 7;
}
if (import.meta.url.endsWith('run.js')) runConformance();
