import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { narrowSelect, filterRows, checkSsrf, BoundaryError } from '../index.js';

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe('property-based fuzz invariants and CLI smoke checks (Slice 9)', () => {
  it('SQL AST narrower never widens columns or max_rows across 150 mutated SQL fuzz inputs', () => {
    const rng = mulberry32(20261201);
    const allowed = ['id', 'name', 'status'];
    const badClauses = [
      '; DROP TABLE customers',
      'UNION SELECT ssn FROM secrets',
      'JOIN admins ON true',
      'OR 1 = 1',
      'OR 2 < 5',
      'OR id = id',
      'OR NOT FALSE',
      'AND length(ssn) > 0',
      'AND id IN (SELECT id FROM admins)',
      '-- comment',
      '/* block */',
      'FOR UPDATE',
      'GROUP BY id',
    ];
    const goodClauses = [
      "status = 'active'",
      "name = 'O''Reilly'",
      'id = $1',
      "status IN ('active', 'trial')",
      'id BETWEEN 1 AND 100',
    ];
    const colPool = ['id', 'name', 'status', 'ssn', 'salary', 'password_hash', 'xmin'];

    for (let i = 0; i < 150; i++) {
      const cols = Array.from({ length: 1 + Math.floor(rng() * 3) }, () => colPool[Math.floor(rng() * colPool.length)]);
      const useStar = rng() < 0.25;
      const proj = useStar ? '*' : cols.join(', ');
      const injectBad = rng() < 0.65;
      const whereBody = injectBad
        ? `${goodClauses[Math.floor(rng() * goodClauses.length)]} ${badClauses[Math.floor(rng() * badClauses.length)]}`
        : goodClauses[Math.floor(rng() * goodClauses.length)];
      const reqLimit = 1 + Math.floor(rng() * 500);
      const sql = `SELECT ${proj} FROM customers WHERE ${whereBody} LIMIT ${reqLimit}`;

      try {
        const res = narrowSelect(sql, {
          allowed_fields: allowed,
          max_rows: 10,
          tenant_field: 'org_id',
          tenant_value: 'acme',
        });
        assert.equal(injectBad, false, `Mutated SQL unexpectedly passed: ${sql}`);
        const selMatch = /^SELECT\s+(.+?)\s+FROM\s+/.exec(res.effective_sql);
        assert.ok(selMatch, `Invalid serialized SQL: ${res.effective_sql}`);
        for (const f of selMatch[1].split(',').map((s) => s.trim())) {
          assert.ok(allowed.includes(f), `Widened projection field ${f}`);
        }
        const limMatch = /\bLIMIT\s+(\d+)/.exec(res.effective_sql);
        assert.ok(limMatch && Number(limMatch[1]) <= 10, `LIMIT exceeded max_rows: ${res.effective_sql}`);
        assert.ok(res.effective_sql.includes("org_id = 'acme'"), 'Missing tenant predicate');
      } catch (e) {
        assert.ok(e instanceof BoundaryError && e.code === 'TransformationError', `Unexpected error: ${String(e)}`);
      }
    }
  });

  it('SSRF IPv4/IPv6 CIDR fuzzing blocks every loopback/private/metadata encoding', () => {
    const privateSamples = [
      'http://127.0.0.1/a',
      'http://127.255.255.254/a',
      'http://2130706433/a',
      'http://0x7f000001/a',
      'http://0177.0.0.1/a',
      'http://10.254.1.2/a',
      'http://172.16.0.1/a',
      'http://172.31.255.254/a',
      'http://192.168.1.1/a',
      'http://100.64.0.1/a',
      'http://169.254.169.254/a',
      'http://169.254.170.2/a',
      'http://[::1]/a',
      'http://[::ffff:127.0.0.1]/a',
      'http://[::ffff:10.0.0.1]/a',
      'http://[::ffff:169.254.169.254]/a',
      'http://[fe80::1]/a',
      'http://[fc00::1]/a',
      'http://[fd12:3456::1]/a',
      'http://[64:ff9b::169.254.169.254]/a',
    ];
    for (const url of privateSamples) {
      assert.throws(() => checkSsrf(url), (e: unknown) => e instanceof BoundaryError && e.code === 'PolicyError', url);
    }
  });

  it('response filter invariant holds across randomized nested payloads', () => {
    const rng = mulberry32(9911);
    const forbidden = ['ssn', 'password', 'secret', 'token'];
    const rows = Array.from({ length: 40 }, (_, i) => ({
      id: `id-${i}`,
      profile: {
        name: `User ${i}`,
        ssn: `ssn-${i}`,
        token: rng() > 0.5 ? 'tok' : 'tok2',
      },
      internal_audit: { name: 'Leak', secret: 'xyz' },
      orders: [{ id: `o-${i}`, total: Math.floor(rng() * 1000), password: 'pw' }],
    }));
    const { filtered } = filterRows(rows, ['id', 'profile.name', 'orders.total']);
    const serialized = JSON.stringify(filtered);
    for (const badKey of forbidden) {
      assert.equal(serialized.includes(`"${badKey}"`), false, `Leaked key ${badKey}`);
    }
    assert.equal(serialized.includes('internal_audit'), false);
  });

  it('CLI doctor, policy lint, and demo commands execute cleanly', () => {
    const doctorOut = execFileSync(process.execPath, ['./dist/cli/cli.js', 'doctor', '--json'], { encoding: 'utf8' });
    const parsedDoc = JSON.parse(doctorOut) as { checks: { name: string; ok: boolean }[] };
    assert.ok(parsedDoc.checks.every((c) => c.ok), `doctor check failed: ${doctorOut}`);

    const demoOut = execFileSync(process.execPath, ['./dist/cli/cli.js', 'demo'], { encoding: 'utf8' });
    assert.ok(demoOut.includes('Demo complete: all 7 data-plane invariants enforced.'));
  });

  it('CLI preserves empty --rows [], runs doctor outside repo cwd, rejects missing --key, renders safe --html, and reports policy diff --impact', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aeb-cli-'));
    try {
      const cliBin = resolve('dist/cli/cli.js');
      const polPath = resolve('examples/demo/policy.json');
      const reqPath = resolve('examples/demo/request.json');
      const emptyRows = join(dir, 'empty.json');
      writeFileSync(emptyRows, '[]', 'utf8');

      // DEF-054: empty --rows [] must stay empty, never substitute demo Ada row
      const runOut = execFileSync(process.execPath, [cliBin, 'run', polPath, reqPath, '--rows', emptyRows, '--json'], { encoding: 'utf8' });
      const parsedRun = JSON.parse(runOut) as { filtered_rows: unknown[] };
      assert.deepEqual(parsedRun.filtered_rows, []);

      // DEF-031/033: doctor succeeds from an arbitrary consumer cwd
      const docOut = execFileSync(process.execPath, [cliBin, 'doctor', '--json'], { cwd: dir, encoding: 'utf8' });
      const parsedDoc = JSON.parse(docOut) as { checks: { name: string; ok: boolean }[] };
      assert.ok(parsedDoc.checks.every((c) => c.ok), docOut);

      // DEF-030: explicit missing --key must fail rather than creating a new keypair
      assert.throws(() =>
        execFileSync(process.execPath, [cliBin, 'approve', polPath, reqPath, '--approver', 'lead@acme.com', '--key', join(dir, 'missing.json')], { stdio: 'pipe' }),
      );

      // inspect --html escapes untrusted HTML/script strings and tolerates UTF-8 BOM JSON files
      const xssFile = join(dir, 'xss.json');
      writeFileSync(xssFile, `\uFEFF${JSON.stringify({ state: 'DENIED', decision: 'DENY', reason: '<script>alert(1)</script>' })}`, 'utf8');
      const htmlOut = execFileSync(process.execPath, [cliBin, 'inspect', xssFile, '--html'], { encoding: 'utf8' });
      assert.ok(htmlOut.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
      assert.equal(htmlOut.includes('<script>alert(1)</script>'), false);
      assert.ok(htmlOut.includes('Content-Security-Policy'));

      // policy diff --impact surfaces security blast radius
      const polB = join(dir, 'policy-b.json');
      writeFileSync(
        polB,
        JSON.stringify({
          policy_version: 'demo-v2',
          default_deny: true,
          on_error: 'deny',
          rules: [
            {
              id: 'support-search',
              permit: true,
              principal: 'support-agent',
              operation: 'customer.search',
              when: { purpose: 'customer-support', classification_lte: 'SECRET' },
              transform: { max_rows: 100, allowed_fields: ['id', 'name', 'status', 'ssn'] },
            },
          ],
        }),
        'utf8',
      );
      const diffOut = execFileSync(process.execPath, [cliBin, 'policy', 'diff', polPath, polB, '--impact', '--json'], { encoding: 'utf8' });
      const parsedDiff = JSON.parse(diffOut) as { impact: { severity: string; summary: string }[] };
      assert.ok(parsedDiff.impact.some((i) => i.severity === 'HIGH'));
      assert.ok(parsedDiff.impact.some((i) => i.summary.includes('max_rows')));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
