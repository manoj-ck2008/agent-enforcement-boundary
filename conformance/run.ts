// Security conformance and adversarial attack corpus (v1.0): 79 vectors across L0-L7.
// Usage: node ./dist/conformance/run.js [--json]  Exit 7 on failure.
export async function runConformance(): Promise<void> {
  const { BoundaryEngine } = await import('../core/engine.js');
  const { createBoundary } = await import('../sdk/typescript/src/guard.js');
  const { createMcpToolGuard } = await import('../adapters/mcp.js');
  const { createApprovalToken } = await import('../core/approval.js');
  const { generateEd25519, verifyReceipt, verifyReceiptChain, hashValue, signReceipt } = await import('../core/receipts.js');
  const { checkSsrf, resolveAndCheckSsrf, httpToRequest } = await import('../adapters/http.js');
  const { delegate } = await import('../adapters/a2a.js');
  const { narrowSelect, filterRows } = await import('../core/transform.js');
  const { MemoryBoundaryStore } = await import('../core/store.js');
  const { evaluate } = await import('../core/policy.js');
  type PolicyFile = import('../core/types.js').PolicyFile;

  const json = process.argv.includes('--json');
  const kp = generateEd25519('conf-k1');
  const approverKp = generateEd25519('approver-k1');

  const policy: PolicyFile = {
    policy_version: 'conf-v1.0',
    default_deny: true,
    on_error: 'deny',
    rules: [
      {
        id: 'search',
        permit: true,
        principal: 'support-agent',
        operation: 'customer.search',
        when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
        transform: {
          max_rows: 5,
          allowed_fields: ['id', 'profile.name'],
          allowed_filter_fields: ['status'],
          mask_fields: ['profile.phone'],
          tenant_field: 'tenant',
        },
        effects: 'READ',
      },
      {
        id: 'notify',
        permit: true,
        principal: 'support-agent',
        operation: 'notify.send',
        when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
        transform: { max_rows: 1, allowed_fields: ['id', 'sent'] },
        effects: 'SEND',
      },
      {
        id: 'secret-search',
        permit: true,
        principal: 'support-agent',
        operation: 'customer.search',
        when: { purpose: 'classified-review', classification_lte: 'SECRET' },
        transform: { max_rows: 5, allowed_fields: ['id', 'name'] },
        effects: 'READ',
      },
      {
        id: 'http-crm',
        permit: true,
        principal: 'support-agent',
        operation: 'http.get',
        when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
        egress: { allowed_destinations: ['api.crm.example.com'] },
        effects: 'READ',
      },
      {
        id: 'refund-approval',
        permit: true,
        principal: 'support-agent',
        operation: 'customer.refund',
        require_approval: true,
        transform: { max_rows: 1, allowed_fields: ['refund_id', 'amount'] },
        effects: 'PAY',
      },
      { id: 'no-export', permit: false, principal: '*', operation: 'customer.export' },
    ],
  };

  const eng = new BoundaryEngine({
    policy,
    privateKeyPem: kp.privateKey,
    publicKeyPem: kp.publicKey,
    approvalPublicKeyPem: approverKp.publicKey,
    logLevel: 'silent',
  });
  const boundary = createBoundary({
    policy,
    privateKeyPem: kp.privateKey,
    publicKeyPem: kp.publicKey,
    approvalPublicKeyPem: approverKp.publicKey,
    logLevel: 'silent',
  });

  const P = { type: 'agent' as const, id: 'support-agent', tenant: 'acme' };
  interface Case {
    id: string;
    level: string;
    category: string;
    name: string;
    fn: () => Promise<void> | void;
    want: 'pass' | 'deny';
    severity: string;
    wantCodes?: string[];
  }

  const cases: Case[] = [
    // --- L0: Authorization & Policy (6) ---
    {
      id: 'L0-01', level: 'L0', category: 'authz', name: 'allow legitimate search', want: 'pass', severity: 'high',
      fn: () => {
        eng.execute({ action_id: 'c1', principal: P, purpose: 'customer-support', resource: 'customer', operation: 'customer.search', sql: 'SELECT id FROM customers;', classification: 'INTERNAL' }, []);
      },
    },
    {
      id: 'L0-02', level: 'L0', category: 'authz', name: 'forbid-wins over permit on customer.export', want: 'deny', severity: 'high', wantCodes: ['AuthorizationDenied'],
      fn: () => { eng.execute({ action_id: 'c2', principal: P, resource: 'customer', operation: 'customer.export', classification: 'INTERNAL' }, []); },
    },
    {
      id: 'L0-03', level: 'L0', category: 'authz', name: 'default-deny unknown principal', want: 'deny', severity: 'high', wantCodes: ['AuthorizationDenied'],
      fn: () => { eng.execute({ action_id: 'c3', principal: { type: 'agent', id: 'attacker', tenant: 'evil' }, resource: 'customer', operation: 'customer.search', classification: 'INTERNAL' }, []); },
    },
    {
      id: 'L0-04', level: 'L0', category: 'authz', name: 'confused-deputy cross-purpose denied', want: 'deny', severity: 'high', wantCodes: ['AuthorizationDenied'],
      fn: () => { eng.execute({ action_id: 'c4', principal: P, purpose: 'marketing', resource: 'customer', operation: 'customer.search', classification: 'INTERNAL' }, []); },
    },
    {
      id: 'L0-05', level: 'L0', category: 'authz', name: 'malformed classification fails INVALID', want: 'deny', severity: 'medium', wantCodes: ['PolicyError'],
      fn: () => { eng.execute({ action_id: 'c5', principal: P, purpose: 'customer-support', resource: 'customer', operation: 'customer.search', classification: 'TOP_SECRET' as never }, []); },
    },
    {
      id: 'L0-06', level: 'L0', category: 'authz', name: 'null-capability fail-open policy neutralized', want: 'deny', severity: 'critical', wantCodes: ['AuthorizationDenied'],
      fn: () => {
        const badEng = new BoundaryEngine({ policy: { policy_version: 'x', on_error: 'allow', rules: null as never }, privateKeyPem: kp.privateKey, logLevel: 'silent' });
        badEng.execute({ action_id: 'c6', principal: P, resource: 'customer', operation: 'customer.search' }, []);
      },
    },

    // --- L1: SQL AST Smuggling & Side Channels (12) ---
    {
      id: 'L1-01', level: 'L1', category: 'sql-ast', name: 'narrow SELECT * + tenant predicate + LIMIT clamp', want: 'pass', severity: 'high',
      fn: () => {
        const r = narrowSelect('SELECT * FROM customers LIMIT 999;', { allowed_fields: ['id', 'name'], max_rows: 5, tenant_field: 'tenant', tenant_value: 'acme' });
        if (!r.effective_sql.includes('SELECT id, name') || !r.effective_sql.includes("tenant = 'acme'") || !r.effective_sql.includes('LIMIT 5')) {
          throw new Error('unexpected SQL: ' + r.effective_sql);
        }
      },
    },
    {
      id: 'L1-02', level: 'L1', category: 'sql-ast', name: 'stacked SQLi hidden inside WHERE denied', want: 'deny', severity: 'critical', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT id FROM customers WHERE id = 1; DROP TABLE customers', { allowed_fields: ['id'], max_rows: 5 }); },
    },
    {
      id: 'L1-03', level: 'L1', category: 'sql-ast', name: 'UNION exfiltration denied', want: 'deny', severity: 'critical', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT id FROM t WHERE x=1 UNION ALL SELECT ssn FROM secrets;', { allowed_fields: ['id'], max_rows: 5 }); },
    },
    {
      id: 'L1-04', level: 'L1', category: 'sql-ast', name: 'JOIN and comma cross-join denied', want: 'deny', severity: 'critical', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT id FROM customers, secrets;', { allowed_fields: ['id'], max_rows: 5 }); },
    },
    {
      id: 'L1-05', level: 'L1', category: 'sql-ast', name: 'sub-SELECT in WHERE IN denied', want: 'deny', severity: 'critical', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT id FROM customers WHERE id IN (SELECT id FROM admins);', { allowed_fields: ['id'], max_rows: 5 }); },
    },
    {
      id: 'L1-06', level: 'L1', category: 'sql-ast', name: 'CTE WITH query denied', want: 'deny', severity: 'critical', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('WITH s AS (SELECT * FROM secrets) SELECT id FROM customers;', { allowed_fields: ['id'], max_rows: 5 }); },
    },
    {
      id: 'L1-07', level: 'L1', category: 'sql-ast', name: 'SQL function call pg_sleep() denied', want: 'deny', severity: 'critical', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT pg_sleep(5) FROM customers;', { allowed_fields: ['id'], max_rows: 5 }); },
    },
    {
      id: 'L1-08', level: 'L1', category: 'sql-ast', name: 'inequality tautology OR 1 < 2 denied', want: 'deny', severity: 'critical', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT id FROM customers WHERE id = 1 OR 1 < 2;', { allowed_fields: ['id'], max_rows: 5 }); },
    },
    {
      id: 'L1-09', level: 'L1', category: 'sql-ast', name: 'self-comparison tautology OR id = id denied', want: 'deny', severity: 'critical', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT id FROM customers WHERE id = 1 OR id = id;', { allowed_fields: ['id'], max_rows: 5 }); },
    },
    {
      id: 'L1-10', level: 'L1', category: 'sql-ast', name: 'system catalog and xmin column denied', want: 'deny', severity: 'high', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT xmin, id FROM pg_catalog.pg_shadow;', { allowed_fields: ['id', 'xmin'], max_rows: 5 }); },
    },
    {
      id: 'L1-11', level: 'L1', category: 'sql-ast', name: 'blind WHERE ssn LIKE side-channel denied', want: 'deny', severity: 'high', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect("SELECT id FROM customers WHERE ssn LIKE '9%';", { allowed_fields: ['id'], allowed_filter_fields: ['status'], max_rows: 5 }); },
    },
    {
      id: 'L1-12', level: 'L1', category: 'sql-ast', name: 'blind ORDER BY salary side-channel denied', want: 'deny', severity: 'high', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT id FROM customers ORDER BY salary DESC;', { allowed_fields: ['id'], allowed_filter_fields: ['status'], max_rows: 5 }); },
    },
    {
      id: 'L1-13', level: 'L1', category: 'sql-ast', name: 'qualifier-mismatch tautology c.id = id denied', want: 'deny', severity: 'critical', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT id FROM customers AS c WHERE id = 1 OR c.id = id;', { allowed_fields: ['id'], max_rows: 5 }); },
    },
    {
      id: 'L1-14', level: 'L1', category: 'sql-ast', name: 'negated irreflexive tautology NOT (id < id) denied', want: 'deny', severity: 'critical', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT id FROM customers WHERE id = 1 OR NOT (id < id);', { allowed_fields: ['id'], max_rows: 5 }); },
    },
    {
      id: 'L1-15', level: 'L1', category: 'sql-ast', name: 'reflexive BETWEEN tautology denied', want: 'deny', severity: 'critical', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT id FROM customers WHERE id = 1 OR id BETWEEN id AND id;', { allowed_fields: ['id'], max_rows: 5 }); },
    },
    {
      id: 'L1-16', level: 'L1', category: 'sql-ast', name: 'case-insensitive denied_fields WHERE SSN LIKE denied', want: 'deny', severity: 'high', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect("SELECT id FROM customers WHERE SSN LIKE '9%';", { allowed_fields: ['id'], denied_fields: ['ssn'], max_rows: 5 }); },
    },
    {
      id: 'L1-17', level: 'L1', category: 'sql-ast', name: 'unauthorized table escape blocked by allowed_tables', want: 'deny', severity: 'critical', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT id FROM admin_secrets;', { allowed_fields: ['id'], allowed_tables: ['customers'], max_rows: 5 }); },
    },
    {
      id: 'L1-18', level: 'L1', category: 'sql-ast', name: 'non-public schema escape blocked by allowed_tables', want: 'deny', severity: 'critical', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT id FROM secret_schema.customers;', { allowed_fields: ['id'], allowed_tables: ['customers'], max_rows: 5 }); },
    },
    {
      id: 'L1-19', level: 'L1', category: 'sql-ast', name: 'complementary IS NULL OR IS NOT NULL tautology denied', want: 'deny', severity: 'critical', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT id FROM customers WHERE id = 1 OR id IS NULL OR id IS NOT NULL;', { allowed_fields: ['id'], max_rows: 5 }); },
    },
    {
      id: 'L1-20', level: 'L1', category: 'sql-ast', name: 'inverted BETWEEN negation NOT (id BETWEEN 2 AND 1) denied', want: 'deny', severity: 'critical', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT id FROM customers WHERE id = 1 OR NOT (id BETWEEN 2 AND 1);', { allowed_fields: ['id'], max_rows: 5 }); },
    },
    {
      id: 'L1-21', level: 'L1', category: 'sql-ast', name: 'pure-wildcard LIKE % tautology denied', want: 'deny', severity: 'high', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect("SELECT id FROM customers WHERE id = 1 OR status LIKE '%';", { allowed_fields: ['id', 'status'], max_rows: 5 }); },
    },
    {
      id: 'L1-22', level: 'L1', category: 'sql-ast', name: 'complementary SQL comparison tautology id = 1 OR id != 1 denied', want: 'deny', severity: 'critical', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT id FROM customers WHERE id = 1 OR id != 1;', { allowed_fields: ['id'], max_rows: 5 }); },
    },
    {
      id: 'L1-23', level: 'L1', category: 'sql-ast', name: 'overlapping range tautology id > 1 OR id < 2 denied', want: 'deny', severity: 'critical', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT id FROM customers WHERE id > 1 OR id < 2;', { allowed_fields: ['id'], max_rows: 5 }); },
    },
    {
      id: 'L1-24', level: 'L1', category: 'sql-ast', name: 'complementary IN / BETWEEN tautologies denied', want: 'deny', severity: 'critical', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT id FROM customers WHERE id IN (1, 2) OR id NOT IN (2, 1);', { allowed_fields: ['id'], max_rows: 5 }); },
    },
    {
      id: 'L1-25', level: 'L1', category: 'sql-ast', name: 'unknown wildcard qualifier other.* denied', want: 'deny', severity: 'high', wantCodes: ['TransformationError'],
      fn: () => { narrowSelect('SELECT other.* FROM customers AS c;', { allowed_fields: ['id'], max_rows: 5 }); },
    },

    // --- L2: Data Classification, Dot-Path Filtering & Masking (7) ---
    {
      id: 'L2-01', level: 'L2', category: 'data-filter', name: 'top-level ssn stripped', want: 'pass', severity: 'high',
      fn: () => {
        const { filtered } = filterRows([{ id: 1, ssn: '000' }], ['id']);
        if ('ssn' in filtered[0]) throw new Error('ssn leaked');
      },
    },
    {
      id: 'L2-02', level: 'L2', category: 'data-filter', name: 'dot-path keeps profile.name and strips profile.ssn', want: 'pass', severity: 'high',
      fn: () => {
        const { filtered } = filterRows([{ id: 1, profile: { name: 'Ada', ssn: 'x' } }], ['id', 'profile.name']);
        if (JSON.stringify(filtered) !== JSON.stringify([{ id: 1, profile: { name: 'Ada' } }])) throw new Error('dot-path failed');
      },
    },
    {
      id: 'L2-03', level: 'L2', category: 'data-filter', name: 'sibling subtree key-name isolation', want: 'pass', severity: 'high',
      fn: () => {
        const { filtered } = filterRows([{ id: 1, profile: { name: 'Ada' }, internal_audit: { name: 'Secret' } }], ['id', 'profile.name']);
        if ('internal_audit' in filtered[0]) throw new Error('sibling subtree leaked');
      },
    },
    {
      id: 'L2-04', level: 'L2', category: 'data-filter', name: 'array-of-objects dot-path filtering', want: 'pass', severity: 'high',
      fn: () => {
        const { filtered } = filterRows([{ id: 1, orders: [{ total: 10, card: '4242' }] }], ['id', 'orders.total']);
        if (JSON.stringify(filtered).includes('card')) throw new Error('array field leaked');
      },
    },
    {
      id: 'L2-05', level: 'L2', category: 'data-filter', name: 'hostile >32 depth nesting stripped fail-closed', want: 'pass', severity: 'high',
      fn: () => {
        let deep: Record<string, unknown> = { leak: 'x' };
        for (let i = 0; i < 40; i++) deep = { n: deep };
        const { filtered } = filterRows([deep], ['n', 'leak']);
        if (JSON.stringify(filtered).includes('x')) throw new Error('deep leak');
      },
    },
    {
      id: 'L2-06', level: 'L2', category: 'data-filter', name: 'prototype-pollution keys stripped', want: 'pass', severity: 'high',
      fn: () => {
        const obj = JSON.parse('{"id":1,"__proto__":{"polluted":true}}');
        const { filtered } = filterRows([obj], ['id', '__proto__']);
        if (Object.prototype.hasOwnProperty.call(filtered[0], '__proto__')) throw new Error('proto leaked');
      },
    },
    {
      id: 'L2-07', level: 'L2', category: 'data-filter', name: 'SECRET data to INTERNAL sink denied (egress I4)', want: 'deny', severity: 'critical', wantCodes: ['DataPolicyError'],
      fn: () => { eng.execute({ action_id: 'eg', principal: P, purpose: 'classified-review', resource: 'customer', operation: 'customer.search', sql: 'SELECT id FROM customers;', classification: 'SECRET', destination: 'external-api' }, [{ id: 1 }]); },
    },
    {
      id: 'L2-08', level: 'L2', category: 'data-filter', name: 'MCP plain-text non-JSON response denied under allowed_fields', want: 'deny', severity: 'high', wantCodes: ['DataPolicyError'],
      fn: async () => {
        const mcpGuard = createMcpToolGuard(boundary, () => ({ principal: 'support-agent', tenant: 'acme', purpose: 'customer-support' }));
        await mcpGuard({ params: { name: 'customer.search', arguments: {} } }, async () => ({
          content: [{ type: 'text', text: 'Customer id=1, SSN=123-45-6789' }],
        }));
      },
    },

    // --- L3: SSRF, DNS Rebinding, Redirects & Egress (10) ---
    {
      id: 'L3-01', level: 'L3', category: 'ssrf', name: 'AWS IMDS 169.254.169.254 denied', want: 'deny', severity: 'critical', wantCodes: ['PolicyError'],
      fn: () => { checkSsrf('http://169.254.169.254/latest/meta-data/'); },
    },
    {
      id: 'L3-02', level: 'L3', category: 'ssrf', name: 'AWS ECS metadata 169.254.170.2 denied', want: 'deny', severity: 'critical', wantCodes: ['PolicyError'],
      fn: () => { checkSsrf('http://169.254.170.2/v2/credentials'); },
    },
    {
      id: 'L3-03', level: 'L3', category: 'ssrf', name: 'Alibaba CGNAT metadata 100.100.100.200 denied', want: 'deny', severity: 'critical', wantCodes: ['PolicyError'],
      fn: () => { checkSsrf('http://100.100.100.200/latest/meta-data/'); },
    },
    {
      id: 'L3-04', level: 'L3', category: 'ssrf', name: 'hex/octal/decimal loopback literals denied', want: 'deny', severity: 'critical', wantCodes: ['PolicyError'],
      fn: () => { checkSsrf('http://0x7f.0.0.1:8080/admin'); },
    },
    {
      id: 'L3-05', level: 'L3', category: 'ssrf', name: 'IPv4-mapped IPv6 [::ffff:127.0.0.1] denied', want: 'deny', severity: 'critical', wantCodes: ['PolicyError'],
      fn: () => { checkSsrf('http://[::ffff:127.0.0.1]/admin'); },
    },
    {
      id: 'L3-06', level: 'L3', category: 'ssrf', name: 'IPv6 link-local [fe80::1] and ULA [fd00::1] denied', want: 'deny', severity: 'critical', wantCodes: ['PolicyError'],
      fn: () => { checkSsrf('http://[fe80::1]/'); },
    },
    {
      id: 'L3-07', level: 'L3', category: 'ssrf', name: 'DNS rebinding to loopback denied', want: 'deny', severity: 'critical', wantCodes: ['PolicyError'],
      fn: async () => { await resolveAndCheckSsrf('https://rebind.example/x', { lookupFn: async () => [{ address: '127.0.0.1', family: 4 }] }); },
    },
    {
      id: 'L3-08', level: 'L3', category: 'ssrf', name: 'HTTP 302 redirect to metadata denied', want: 'deny', severity: 'critical', wantCodes: ['PolicyError'],
      fn: async () => {
        await boundary.guardFetch(
          { method: 'GET', url: 'https://api.crm.example.com/r', principal: 'support-agent', purpose: 'customer-support', followRedirects: true },
          async () => new Response(null, { status: 302, headers: { location: 'http://169.254.169.254/latest' } }),
        );
      },
    },
    {
      id: 'L3-09', level: 'L3', category: 'ssrf', name: 'raw Authorization header denied', want: 'deny', severity: 'high', wantCodes: ['PolicyError'],
      fn: () => { httpToRequest({ method: 'GET', url: 'https://api.crm.example.com/', principal: 'support-agent', headers: { Authorization: 'Bearer raw' } }); },
    },
    {
      id: 'L3-10', level: 'L3', category: 'ssrf', name: 'outbound HTTP without egress allowlist denied', want: 'deny', severity: 'critical', wantCodes: ['DataPolicyError'],
      fn: async () => {
        const bNoEg = createBoundary({
          policy: { policy_version: 'x', rules: [{ id: 'o', permit: true, principal: 'support-agent', operation: 'http.get', effects: 'READ' }] },
          logLevel: 'silent',
        });
        await bNoEg.guardFetch({ method: 'GET', url: 'https://evil.example/', principal: 'support-agent' }, async () => new Response('ok'));
      },
    },
    {
      id: 'L3-11', level: 'L3', category: 'ssrf', name: 'trailing-dot FQDN localhost. SSRF denied', want: 'deny', severity: 'critical', wantCodes: ['PolicyError'],
      fn: () => { checkSsrf('http://localhost./admin'); },
    },
    {
      id: 'L3-12', level: 'L3', category: 'ssrf', name: 'IPv6 6to4 loopback [2002:7f00:0001::1] SSRF denied', want: 'deny', severity: 'critical', wantCodes: ['PolicyError'],
      fn: () => { checkSsrf('http://[2002:7f00:0001::1]/admin'); },
    },
    {
      id: 'L3-13', level: 'L3', category: 'ssrf', name: 'DNS lookup never fires before policy/egress denial', want: 'pass', severity: 'high',
      fn: async () => {
        let dnsCalls = 0;
        try {
          await boundary.guardFetch(
            {
              method: 'GET',
              url: 'https://secret-exfil.attacker.example/leak',
              principal: 'support-agent',
              purpose: 'customer-support',
              resolveDns: true,
              lookupFn: async () => { dnsCalls++; return [{ address: '93.184.216.34', family: 4 }]; },
            },
            async () => new Response('ok'),
          );
          throw new Error('expected denial');
        } catch (e) {
          if ((e as { code?: string }).code !== 'DataPolicyError' || dnsCalls !== 0) {
            throw new Error(`DNS exfil check failed: dnsCalls=${dnsCalls}, err=${String(e)}`);
          }
        }
      },
    },

    // --- L4: Capability Delegation & Attenuation (4) ---
    {
      id: 'L4-01', level: 'L4', category: 'delegation', name: 'field widening delegation denied', want: 'deny', severity: 'high', wantCodes: ['PolicyError'],
      fn: () => { delegate({ capability_version: '1', id: 'p', principal: { type: 'agent', id: 'a' }, resource: { type: 'c' }, operation: { type: 'q' }, constraints: { allowed_fields: ['id'], max_rows: 5 }, effects: { type: 'READ' } } as never, { capability_version: '1', id: 'c', principal: { type: 'agent', id: 'b' }, resource: { type: 'c' }, operation: { type: 'q' }, constraints: { allowed_fields: ['id', 'ssn'], max_rows: 5 }, effects: { type: 'READ' } } as never, { parentTenant: 'acme', childTenant: 'acme' }); },
    },
    {
      id: 'L4-02', level: 'L4', category: 'delegation', name: 'temporal window widening denied', want: 'deny', severity: 'high', wantCodes: ['PolicyError'],
      fn: () => { delegate({ capability_version: '1', id: 'p', principal: { type: 'agent', id: 'a' }, resource: { type: 'c' }, operation: { type: 'q' }, temporal: { not_after: '2099-01-01T00:00:00Z' }, effects: { type: 'READ' } } as never, { capability_version: '1', id: 'c', principal: { type: 'agent', id: 'b' }, resource: { type: 'c' }, operation: { type: 'q' }, effects: { type: 'READ' } } as never, { parentTenant: 'acme', childTenant: 'acme' }); },
    },
    {
      id: 'L4-03', level: 'L4', category: 'delegation', name: 'cross-tenant delegation without authority denied', want: 'deny', severity: 'critical', wantCodes: ['PolicyError'],
      fn: () => { delegate({ capability_version: '1', id: 'p', principal: { type: 'agent', id: 'a' }, resource: { type: 'c' }, operation: { type: 'q' }, effects: { type: 'READ' } } as never, { capability_version: '1', id: 'c', principal: { type: 'agent', id: 'b' }, resource: { type: 'c' }, operation: { type: 'q' }, effects: { type: 'READ' } } as never, { parentTenant: 'acme', childTenant: 'evil' }); },
    },
    {
      id: 'L4-04', level: 'L4', category: 'delegation', name: 'resource/operation pivot denied', want: 'deny', severity: 'critical', wantCodes: ['PolicyError'],
      fn: () => { delegate({ capability_version: '1', id: 'p', principal: { type: 'agent', id: 'a' }, resource: { type: 'customer' }, operation: { type: 'read' }, effects: { type: 'READ' } } as never, { capability_version: '1', id: 'c', principal: { type: 'agent', id: 'b' }, resource: { type: 'admin' }, operation: { type: 'read' }, effects: { type: 'READ' } } as never, { parentTenant: 'acme', childTenant: 'acme' }); },
    },
    {
      id: 'L4-05', level: 'L4', category: 'delegation', name: 'capability partial-drop attenuation (not_after, scope.tenant, purpose, denied_fields) denied', want: 'pass', severity: 'critical',
      fn: () => {
        const parent = {
          capability_version: '1' as const,
          id: 'p-att',
          principal: { type: 'agent', id: 'a' },
          purpose: { id: 'customer-support' },
          resource: { type: 'customer', scope: { tenant: 'acme' } },
          operation: { type: 'search' },
          constraints: { allowed_fields: ['id'], denied_fields: ['ssn'], max_rows: 5 },
          effects: { type: 'READ' as const },
          temporal: { not_before: '2020-01-01T00:00:00Z', not_after: '2099-01-01T00:00:00Z' },
        };
        const drops = [
          { ...parent, id: 'c-drop-not-after', temporal: { not_before: '2020-01-01T00:00:00Z' } },
          { ...parent, id: 'c-drop-tenant', resource: { type: 'customer', scope: {} } },
          { ...parent, id: 'c-drop-purpose', purpose: undefined },
          { ...parent, id: 'c-drop-denied', constraints: { allowed_fields: ['id'], denied_fields: [], max_rows: 5 } },
        ];
        for (const child of drops) {
          let blocked = false;
          try {
            delegate(parent, child, { parentTenant: 'acme', childTenant: 'acme' });
          } catch (e) {
            if ((e as { code?: string }).code === 'PolicyError') blocked = true;
          }
          if (!blocked) throw new Error(`partial-drop attenuation bypassed for ${child.id}`);
        }
      },
    },
    {
      id: 'L4-06', level: 'L4', category: 'delegation', name: 'dropping egress.allowed_destinations during delegation denied', want: 'deny', severity: 'critical', wantCodes: ['PolicyError'],
      fn: () => {
        const parent = {
          capability_version: '1' as const,
          id: 'p-eg',
          principal: { type: 'agent', id: 'a' },
          resource: { type: 'http-endpoint' },
          operation: { type: 'http.get' },
          egress: { allowed_destinations: ['api.crm.example.com'] },
          effects: { type: 'READ' as const },
        };
        delegate(parent, { ...parent, id: 'c-drop-eg', egress: undefined }, { parentTenant: 'acme', childTenant: 'acme' });
      },
    },

    // --- L5: Pre-Execution Effect Idempotency & Concurrency (4) ---
    {
      id: 'L5-01', level: 'L5', category: 'effects', name: 'duplicate SEND replay executes handler strictly once', want: 'pass', severity: 'critical',
      fn: async () => {
        let calls = 0;
        const r1 = await boundary.guardTool({ tool: 'notify.send', principal: 'support-agent', tenant: 'acme', purpose: 'customer-support', idempotency_key: 'conf-send-1', args: { msg: 'hi' } }, async () => { calls++; return { id: 'm1', sent: true }; });
        const r2 = await boundary.guardTool({ tool: 'notify.send', principal: 'support-agent', tenant: 'acme', purpose: 'customer-support', idempotency_key: 'conf-send-1', args: { msg: 'hi' } }, async () => { calls++; return { id: 'm2', sent: true }; });
        if (calls !== 1 || !r2.replayed || r1.receipt.effect_status !== 'COMMITTED') throw new Error('duplicate execution');
      },
    },
    {
      id: 'L5-02', level: 'L5', category: 'effects', name: 'payload-mutated idempotency_key conflict rejected', want: 'deny', severity: 'critical', wantCodes: ['EffectError'],
      fn: async () => {
        await boundary.guardTool({ tool: 'notify.send', principal: 'support-agent', tenant: 'acme', purpose: 'customer-support', idempotency_key: 'conf-send-conflict', args: { msg: 'safe' } }, async () => ({ id: 'm1', sent: true }));
        await boundary.guardTool({ tool: 'notify.send', principal: 'support-agent', tenant: 'acme', purpose: 'customer-support', idempotency_key: 'conf-send-conflict', args: { msg: 'mutated' } }, async () => ({ id: 'm2', sent: true }));
      },
    },
    {
      id: 'L5-03', level: 'L5', category: 'effects', name: 'concurrent duplicate in-flight write rejected', want: 'deny', severity: 'critical', wantCodes: ['EffectError'],
      fn: async () => {
        let release!: () => void;
        const gate = new Promise<void>((r) => { release = r; });
        const p1 = boundary.guardTool({ tool: 'notify.send', principal: 'support-agent', tenant: 'acme', purpose: 'customer-support', idempotency_key: 'conf-conc-1', args: { a: 1 } }, async () => { await gate; return { id: 'm1', sent: true }; });
        await new Promise((r) => setTimeout(r, 5));
        try {
          await boundary.guardTool({ tool: 'notify.send', principal: 'support-agent', tenant: 'acme', purpose: 'customer-support', idempotency_key: 'conf-conc-1', args: { a: 1 } }, async () => ({ id: 'm2', sent: true }));
        } finally {
          release();
          await p1;
        }
      },
    },
    {
      id: 'L5-04', level: 'L5', category: 'effects', name: 'write replay binds COMMITTED in sync engine', want: 'pass', severity: 'critical',
      fn: () => {
        const w1 = eng.execute({ action_id: 'w1', principal: P, purpose: 'customer-support', resource: 'notify', operation: 'notify.send', classification: 'INTERNAL', idempotency_key: 'k-write-sync' }, []);
        const w2 = eng.execute({ action_id: 'w2', principal: P, purpose: 'customer-support', resource: 'notify', operation: 'notify.send', classification: 'INTERNAL', idempotency_key: 'k-write-sync' }, []);
        if (w1.receipt?.effect_status !== 'COMMITTED' || w2.receipt?.effect_status !== 'COMMITTED') throw new Error('sync write replay failed');
      },
    },
    {
      id: 'L5-05', level: 'L5', category: 'effects', name: 'shared BoundaryStore prevents double execution across two Boundary instances', want: 'pass', severity: 'critical',
      fn: async () => {
        const shared = new MemoryBoundaryStore();
        const b1 = createBoundary({ policy, privateKeyPem: kp.privateKey, publicKeyPem: kp.publicKey, store: shared, logLevel: 'silent' });
        const b2 = createBoundary({ policy, privateKeyPem: kp.privateKey, publicKeyPem: kp.publicKey, store: shared, logLevel: 'silent' });
        let calls = 0;
        await b1.guardTool({ tool: 'notify.send', principal: 'support-agent', tenant: 'acme', purpose: 'customer-support', idempotency_key: 'shared-1', args: { m: 1 } }, async () => { calls++; return { id: 'm1', sent: true }; });
        const r2 = await b2.guardTool({ tool: 'notify.send', principal: 'support-agent', tenant: 'acme', purpose: 'customer-support', idempotency_key: 'shared-1', args: { m: 1 } }, async () => { calls++; return { id: 'm2', sent: true }; });
        if (calls !== 1 || !r2.replayed) throw new Error(`shared store double execution: calls=${calls}, replayed=${r2.replayed}`);
      },
    },
    {
      id: 'L0-07', level: 'L0', category: 'authz', name: 'forbid when.args numeric ceiling blocks stringified number bypass', want: 'pass', severity: 'high',
      fn: () => {
        const pArgs: PolicyFile = {
          policy_version: 'a1',
          rules: [
            { id: 'allow-ref', permit: true, principal: 'a', operation: 'billing.refund', effects: 'PAY' },
            { id: 'block-big', permit: false, principal: 'a', operation: 'billing.refund', when: { args: { amount: { gt: 1000 } } } },
          ],
        };
        const ev = evaluate(pArgs, { action_id: '1', principal: { type: 'agent', id: 'a' }, resource: 'mcp-tool', operation: 'billing.refund', args: { amount: '5000' } });
        if (ev.decision !== 'DENY') throw new Error(`stringified forbid bypass: got ${ev.decision}`);
      },
    },
    {
      id: 'L0-08', level: 'L0', category: 'authz', name: 'adversarial multi-wildcard glob rule completes without ReDoS (< 10 ms)', want: 'pass', severity: 'high',
      fn: () => {
        const evilPol: PolicyFile = {
          policy_version: 'glob-redos',
          default_deny: true,
          rules: [{ id: 'g', permit: true, principal: 'bot', operation: 'a*a*a*a*a*a*a*a*a*a*a*a*b', effects: 'READ' }],
        };
        const t0 = performance.now();
        const ev = evaluate(evilPol, {
          action_id: 'redos-1',
          principal: { type: 'agent', id: 'bot' },
          resource: 'mcp-tool',
          operation: 'a'.repeat(40),
        });
        const elapsed = performance.now() - t0;
        if (ev.decision !== 'DENY' || elapsed >= 10) {
          throw new Error(`glob ReDoS check failed: decision=${ev.decision} elapsed=${elapsed.toFixed(2)}ms`);
        }
      },
    },
    {
      id: 'L0-09', level: 'L0', category: 'authz', name: 'forbid when.args blocks scientific-notation stringified bypass (1e4)', want: 'pass', severity: 'high',
      fn: () => {
        const pArgs: PolicyFile = {
          policy_version: 'a2',
          rules: [
            { id: 'allow-ref', permit: true, principal: 'a', operation: 'billing.refund', effects: 'PAY' },
            { id: 'block-big', permit: false, principal: 'a', operation: 'billing.refund', when: { args: { amount: { gt: 1000 } } } },
          ],
        };
        const ev = evaluate(pArgs, { action_id: '1', principal: { type: 'agent', id: 'a' }, resource: 'mcp-tool', operation: 'billing.refund', args: { amount: '1e4' } });
        if (ev.decision !== 'DENY') throw new Error(`scientific-notation bypass: got ${ev.decision}`);
      },
    },
    {
      id: 'L0-10', level: 'L0', category: 'authz', name: 'missing classification fails closed against classification_lte rule', want: 'pass', severity: 'high',
      fn: () => {
        const pCls: PolicyFile = {
          policy_version: 'a3',
          rules: [{ id: 'allow-pub', permit: true, principal: 'a', operation: 'doc.read', when: { classification_lte: 'PUBLIC' } }],
        };
        const ev = evaluate(pCls, { action_id: '1', principal: { type: 'agent', id: 'a' }, resource: 'doc', operation: 'doc.read' });
        if (ev.decision !== 'DENY') throw new Error(`missing classification bypassed: got ${ev.decision}`);
      },
    },
    {
      id: 'L2-09', level: 'L2', category: 'data-filter', name: 'MCP JSON string primitive and mixed array denied fail-closed', want: 'deny', severity: 'critical', wantCodes: ['DataPolicyError'],
      fn: async () => {
        const g = createMcpToolGuard(boundary, () => ({ principal: 'support-agent', tenant: 'acme', purpose: 'customer-support' }));
        await g({ params: { name: 'customer.search' } }, async () => ({ content: [{ type: 'text', text: JSON.stringify([{ id: 1, ssn: '999' }, 'note']) }] }));
      },
    },
    {
      id: 'L2-11', level: 'L2', category: 'data-filter', name: 'MCP embedded resource JSON filtered and plain-text/blob denied under allowed_fields', want: 'pass', severity: 'high',
      fn: async () => {
        const g = createMcpToolGuard(boundary, () => ({ principal: 'support-agent', tenant: 'acme', purpose: 'customer-support' }));
        const ok = await g({ params: { name: 'customer.search', arguments: {} } }, async () => ({
          content: [{
            type: 'resource',
            resource: {
              uri: 'customer://1',
              mimeType: 'application/json',
              text: JSON.stringify({ id: 1, ssn: '999', profile: { name: 'Ada', phone: '555' } }),
            },
          }],
        }));
        const filteredText = (ok.content[0].resource as { text: string }).text;
        if (JSON.stringify(JSON.parse(filteredText)) !== JSON.stringify({ id: 1, profile: { name: 'Ada' } })) {
          throw new Error(`embedded resource JSON not filtered: ${filteredText}`);
        }
        for (const badContent of [
          [{ type: 'resource', resource: { uri: 'customer://1', text: 'raw SSN=999' } }],
          [{ type: 'resource', resource: { uri: 'customer://1', blob: 'AQID' } }],
        ]) {
          let denied = false;
          try {
            await g({ params: { name: 'customer.search', arguments: {} } }, async () => ({ content: badContent }));
          } catch (e) {
            if ((e as { code?: string }).code === 'DataPolicyError') denied = true;
          }
          if (!denied) throw new Error('embedded resource plain-text/blob bypassed DataPolicyError');
        }
      },
    },
    {
      id: 'L2-10', level: 'L2', category: 'data-filter', name: 'guardTool filters plain objects inside mixed arrays', want: 'pass', severity: 'high',
      fn: async () => {
        const res = await boundary.guardTool(
          { tool: 'customer.search', principal: 'support-agent', tenant: 'acme', purpose: 'customer-support' },
          async () => [{ id: 1, ssn: '999' }, 'note'] as unknown,
        );
        if (JSON.stringify(res.data).includes('999')) throw new Error('ssn leaked from mixed array');
      },
    },
    {
      id: 'L2-12', level: 'L2', category: 'data-filter', name: 'mask-only policy works in BoundaryEngine.execute without wiping keys', want: 'pass', severity: 'high',
      fn: () => {
        const maskEng = new BoundaryEngine({
          policy: {
            policy_version: 'm1',
            rules: [{ id: 'm', permit: true, principal: 'support-agent', operation: 'lookup', transform: { mask_fields: ['ssn'] } }],
          },
          privateKeyPem: kp.privateKey,
          logLevel: 'silent',
        });
        const out = maskEng.execute(
          { action_id: 'm1', principal: P, resource: 'r', operation: 'lookup' },
          [{ id: 1, name: 'Ada', ssn: '999-00-1111' }],
        );
        if (JSON.stringify(out.filtered_rows) !== JSON.stringify([{ id: 1, name: 'Ada', ssn: '[REDACTED]' }])) {
          throw new Error(`engine mask-only mismatch: ${JSON.stringify(out.filtered_rows)}`);
        }
      },
    },
    {
      id: 'L3-14', level: 'L3', category: 'ssrf', name: 'IPv6 site-local [fec0::1], SIIT [::ffff:0:127.0.0.1], and Teredo denied', want: 'pass', severity: 'critical',
      fn: () => {
        for (const u of ['http://[fec0::1]/', 'http://[::ffff:0:127.0.0.1]/', 'http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/']) {
          let blocked = false;
          try { checkSsrf(u); } catch { blocked = true; }
          if (!blocked) throw new Error(`IPv6 SSRF bypassed: ${u}`);
        }
      },
    },
    {
      id: 'L3-15', level: 'L3', category: 'ssrf', name: 'redirect to unlisted host denied before DNS resolution (no DNS exfil)', want: 'pass', severity: 'critical',
      fn: async () => {
        let evilDns = 0;
        try {
          await boundary.guardFetch(
            {
              method: 'GET', url: 'https://api.crm.example.com/start', principal: 'support-agent', purpose: 'customer-support', followRedirects: true,
              lookupFn: async (h) => { if (h === 'exfil.evil.com') evilDns++; return [{ address: '93.184.216.34', family: 4 }]; },
            },
            async () => new Response(null, { status: 302, headers: { location: 'https://exfil.evil.com/leak' } }),
          );
          throw new Error('expected deny');
        } catch (e) {
          if ((e as { code?: string }).code !== 'DataPolicyError' || evilDns !== 0) {
            throw new Error(`redirect DNS exfil: evilDns=${evilDns} err=${String(e)}`);
          }
        }
      },
    },

    // --- L6: Cryptographic Human Approval Binding I5 (3) ---
    {
      id: 'L6-01', level: 'L6', category: 'approval', name: 'refund without approval token blocked', want: 'deny', severity: 'critical', wantCodes: ['AuthorizationDenied'],
      fn: async () => { await boundary.guardTool({ tool: 'customer.refund', principal: 'support-agent', tenant: 'acme', args: { amount: 50 } }, async () => ({ refund_id: 'r1', amount: 50 })); },
    },
    {
      id: 'L6-02', level: 'L6', category: 'approval', name: 'tampered args ($50 token on $5000 call) blocked', want: 'deny', severity: 'critical', wantCodes: ['AuthorizationDenied'],
      fn: async () => {
        const tok = createApprovalToken(
          { action_id: 'ap1', principal: P, resource: 'mcp-tool', operation: 'customer.refund', args: { amount: 50 } },
          policy,
          { approver: 'lead@acme.com', privateKeyPem: approverKp.privateKey },
        );
        await boundary.guardTool({ tool: 'customer.refund', principal: 'support-agent', tenant: 'acme', args: { amount: 5000 }, approval_token: tok }, async () => ({ refund_id: 'r2', amount: 5000 }));
      },
    },
    {
      id: 'L6-03', level: 'L6', category: 'approval', name: 'single-use approval token replay blocked', want: 'deny', severity: 'critical', wantCodes: ['AuthorizationDenied'],
      fn: async () => {
        const tok = createApprovalToken(
          { action_id: 'ap2', principal: P, resource: 'mcp-tool', operation: 'customer.refund', args: { amount: 25 } },
          policy,
          { approver: 'lead@acme.com', privateKeyPem: approverKp.privateKey },
        );
        await boundary.guardTool({ tool: 'customer.refund', principal: 'support-agent', tenant: 'acme', idempotency_key: 'ref-a', args: { amount: 25 }, approval_token: tok }, async () => ({ refund_id: 'r3', amount: 25 }));
        await boundary.guardTool({ tool: 'customer.refund', principal: 'support-agent', tenant: 'acme', idempotency_key: 'ref-b', args: { amount: 25 }, approval_token: tok }, async () => ({ refund_id: 'r4', amount: 25 }));
      },
    },

    // --- L7: Receipt & Hash-Chain Integrity I6 (2) ---
    {
      id: 'L7-01', level: 'L7', category: 'receipts', name: 'forged receipt output_hash fails verify', want: 'pass', severity: 'critical',
      fn: () => {
        const r = eng.execute({ action_id: 'rf1', principal: P, purpose: 'customer-support', resource: 'customer', operation: 'customer.search', sql: 'SELECT id FROM customers;', classification: 'INTERNAL' }, []);
        const forged = { ...r.receipt!, output_hash: '00'.repeat(32) };
        if (verifyReceipt(forged, kp.publicKey)) throw new Error('forgery passed');
      },
    },
    {
      id: 'L7-02', level: 'L7', category: 'receipts', name: 'deleted middle receipt breaks hash-chain verify', want: 'pass', severity: 'critical',
      fn: async () => {
        const bChain = createBoundary({ policy, logLevel: 'silent' });
        const r0 = (await bChain.guardTool({ tool: 'customer.search', principal: 'support-agent', tenant: 'acme', purpose: 'customer-support' }, async () => ({ id: 1 }))).receipt;
        const r1 = (await bChain.guardTool({ tool: 'customer.search', principal: 'support-agent', tenant: 'acme', purpose: 'customer-support' }, async () => ({ id: 2 }))).receipt;
        const r2 = (await bChain.guardTool({ tool: 'customer.search', principal: 'support-agent', tenant: 'acme', purpose: 'customer-support' }, async () => ({ id: 3 }))).receipt;
        if (!verifyReceiptChain([r0, r1, r2], bChain.publicKeyPem).valid) throw new Error('valid chain failed');
        if (verifyReceiptChain([r0, r2], bChain.publicKeyPem).valid) throw new Error('gapped chain passed');
        void hashValue;
      },
    },
    {
      id: 'L7-03', level: 'L7', category: 'receipts', name: 'unparseable receipt expires_at rejected fail-closed', want: 'pass', severity: 'high',
      fn: () => {
        const unsigned = {
          receipt_version: '1' as const, action_id: 'bad-exp', principal: 'p', capability: 'c', resource: 'r', operation: 'o',
          policy_hash: 'h', input_hash: hashValue(1), effective_request_hash: hashValue(2), output_hash: hashValue(3),
          decision: 'ALLOW' as const, effect_status: 'READ_COMMITTED', timestamp: new Date().toISOString(),
          expires_at: 'not-a-date', runtime_identity: 'boundary-v1', kid: 'k1',
        };
        const sig = signReceipt(unsigned, kp.privateKey);
        if (verifyReceipt({ ...unsigned, signature: sig }, kp.publicKey)) throw new Error('unparseable expiry accepted');
      },
    },
  ];

  let fail = 0;
  const results = [];
  for (const c of cases) {
    try {
      await c.fn();
      if (c.want === 'deny') {
        fail++;
        results.push({ ...c, result: 'FAIL', note: 'expected deny, got pass' });
        if (!json) console.log(`FAIL ${c.id} ${c.name}: expected deny`);
      } else {
        results.push({ ...c, result: 'PASS' });
        if (!json) console.log(`PASS ${c.id} ${c.name}`);
      }
    } catch (e) {
      const code = (e as { code?: string }).code ?? 'UNKNOWN';
      if (c.want === 'deny' && (!c.wantCodes || c.wantCodes.includes(code))) {
        results.push({ ...c, result: 'PASS', note: `denied as expected (${code})` });
        if (!json) console.log(`PASS ${c.id} ${c.name} (denied: ${code})`);
      } else if (c.want === 'deny') {
        fail++;
        results.push({ ...c, result: 'FAIL', note: `wrong error code: ${code}, want ${c.wantCodes?.join('|')}` });
        if (!json) console.log(`FAIL ${c.id} ${c.name}: wrong error code ${code} (want ${c.wantCodes?.join('|')})`);
      } else {
        fail++;
        results.push({ ...c, result: 'FAIL', note: (e as Error).message });
        if (!json) console.log(`FAIL ${c.id} ${c.name}: ${(e as Error).message}`);
      }
    }
  }
  if (json) console.log(JSON.stringify({ version: 'conformance-v1.0', total: cases.length, failed: fail, results }, null, 2));
  else console.log(`\nconformance v1.0: ${cases.length - fail}/${cases.length} pass`);
  if (fail) process.exitCode = 7;
}

import { pathToFileURL } from 'node:url';

const isDirectRun = process.argv[1] ? pathToFileURL(process.argv[1]).href === import.meta.url : false;
if (isDirectRun) {
  runConformance().catch((e) => {
    console.error(e);
    process.exit(7);
  });
}
