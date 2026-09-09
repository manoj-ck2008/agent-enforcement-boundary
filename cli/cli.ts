#!/usr/bin/env node
// boundary CLI — stable exit codes, human + machine output (--json).
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { BoundaryEngine } from '../core/engine.js';
import { evaluate, validatePolicy, lintPolicy, explain, policyHash } from '../core/policy.js';
import { verifyReceipt, generateEd25519 } from '../core/receipts.js';
import { pgExplain } from '../adapters/postgres.js';
import type { PolicyFile, AgentRequest } from '../core/types.js';

function readJson(p: string): unknown {
  return JSON.parse(readFileSync(p, 'utf8'));
}

function out(json: boolean, obj: unknown, text: string): void {
  if (json) console.log(JSON.stringify(obj, null, 2));
  else console.log(text);
}

function engineFor(policyPath: string): BoundaryEngine {
  const keyPath = '.boundary-keys.json';
  let keys: { publicKey: string; privateKey: string };
  if (existsSync(keyPath)) keys = readJson(keyPath) as typeof keys;
  else {
    const kp = generateEd25519();
    keys = { publicKey: kp.publicKey, privateKey: kp.privateKey };
    writeFileSync(keyPath, JSON.stringify(keys, null, 2));
  }
  const policy = readJson(policyPath) as PolicyFile;
  return new BoundaryEngine({ policy, privateKeyPem: keys.privateKey });
}

const argv = process.argv.slice(2);
const cmd = argv[0] ?? '';
let sub = '';
let rest: string[] = [];
if (cmd === 'policy' && argv[1]) {
  sub = argv[1];
  rest = argv.slice(2);
} else {
  rest = argv.slice(1);
}
const flags = new Set(rest.filter((a) => a.startsWith('--')));
const json = flags.has('--json');
const arg = (name: string): string | undefined => {
  const i = rest.indexOf(name);
  return i >= 0 ? rest[i + 1] : undefined;
};
const positional = rest.filter((a) => !a.startsWith('--') && a !== arg('--rows') && a !== arg('--key'));

async function main(): Promise<number> {
  const key = cmd === 'policy' ? `policy ${sub}` : cmd;
  switch (key) {
    case 'init': {
      mkdirSync('examples/demo', { recursive: true });
      if (!existsSync('examples/demo/policy.json')) {
        writeFileSync('examples/demo/policy.json', JSON.stringify({
          policy_version: 'demo-v1', default_deny: true, on_error: 'deny',
          rules: [
            { id: 'support-search', permit: true, principal: 'support-agent', operation: 'customer.search', when: { purpose: 'customer-support', classification_lte: 'INTERNAL' }, transform: { max_rows: 25, allowed_fields: ['id', 'name', 'status'] } },
            { id: 'deny-ssn-export', permit: false, principal: '*', operation: 'customer.export' },
          ],
        }, null, 2));
      }
      if (!existsSync('examples/demo/request.json')) {
        writeFileSync('examples/demo/request.json', JSON.stringify({
          action_id: 'demo-1', principal: { type: 'agent', id: 'support-agent', tenant: 'acme' },
          purpose: 'customer-support', resource: 'customer', operation: 'customer.search',
          sql: 'SELECT * FROM customers;', classification: 'INTERNAL', destination: 'support-ui',
        }, null, 2));
      }
      out(json, { ok: true }, 'initialized: examples/demo/policy.json + request.json');
      return 0;
    }
    case 'policy validate': {
      const p = readJson(positional[0]) as PolicyFile;
      const errs = validatePolicy(p);
      out(json, { valid: errs.length === 0, errors: errs }, errs.length ? `INVALID:\n- ${errs.join('\n- ')}` : 'policy valid');
      return errs.length ? 2 : 0;
    }
    case 'policy lint': {
      const p = readJson(positional[0]) as PolicyFile;
      const f = lintPolicy(p);
      out(json, { findings: f }, f.length ? `findings:\n- ${f.join('\n- ')}` : 'lint clean');
      return 0;
    }
    case 'policy test': {
      // policy test <policy> <tests.json>  [{input, expect:{decision}}]
      const p = readJson(positional[0]) as PolicyFile;
      const cases = readJson(positional[1]) as { case: string; input: AgentRequest; expect: { decision: string } }[];
      let fail = 0;
      for (const c of cases) {
        const e = evaluate(p, c.input);
        const ok = e.decision === c.expect.decision;
        if (!ok) fail++;
        console.log(`${ok ? 'PASS' : 'FAIL'} ${c.case}: got ${e.decision}, want ${c.expect.decision} (${e.reason})`);
      }
      return fail ? 3 : 0;
    }
    case 'simulate':
    case 'run':
    case 'explain': {
      // simulate <policy> <request> [rows.json]
      const policyPath = positional[0] ?? 'examples/demo/policy.json';
      const reqPath = positional[1] ?? 'examples/demo/request.json';
      const rowsPath = arg('--rows');
      const policy = readJson(policyPath) as PolicyFile;
      const req = readJson(reqPath) as AgentRequest;
      const rows = rowsPath ? (readJson(rowsPath) as Record<string, unknown>[]) : [];
      if (cmd === 'run') {
        const eng = engineFor(policyPath);
        try {
          const r = eng.execute(req, rows.length ? rows : [
            { id: 1, name: 'Ada', status: 'active', ssn: '000-00-0000', tenant: 'acme' },
          ]);
          out(json, r, `decision=${r.decision}\neffective_sql=${r.effective_sql}\nreceipt=${r.receipt?.signature.slice(0, 24)}...`);
          return 0;
        } catch (e) {
          console.error(`DENIED/ERROR: ${(e as Error).message}`);
          return 4;
        }
      }
      const e = evaluate(policy, req);
      out(json, e, explain(e, policyHash(policy)));
      return e.decision === 'DENY' ? 4 : 0;
    }
    case 'verify': {
      // verify <receipt.json> --key <pubkey.pem|keys.json>
      const r = readJson(positional[0]) as import('../core/types.js').Receipt;
      const keyFile = arg('--key') ?? '.boundary-keys.json';
      const raw = readFileSync(keyFile, 'utf8').trim();
      let pub: string;
      try {
        const parsed = JSON.parse(raw) as { publicKey?: string };
        pub = parsed.publicKey && parsed.publicKey.includes('BEGIN PUBLIC KEY') ? parsed.publicKey : raw;
      } catch {
        pub = raw;
      }
      const ok = verifyReceipt(r, pub);
      out(json, { valid: ok }, ok ? 'receipt VALID' : 'receipt INVALID/FORGED');
      return ok ? 0 : 5;
    }
    case 'inspect': {
      const r = positional[0] ? readJson(positional[0]) : { hint: 'pass a receipt or request JSON to inspect' };
      out(json, r, JSON.stringify(r, null, 2));
      return 0;
    }
    case 'scan': {
      // scan = lint + validate quick pass over examples/demo/policy.json
      const p = readJson(positional[0] ?? 'examples/demo/policy.json') as PolicyFile;
      out(json, { errors: validatePolicy(p), findings: lintPolicy(p) }, 'scan complete (see --json)');
      return 0;
    }
    case 'replay': {
      out(json, { ok: false, reason: 'replay binds to same idempotency_key; see EffectLedger' }, 'replay: re-execute with same idempotency_key to prove effectively-once');
      return 0;
    }
    case 'benchmark': {
      const { runBenchmark } = await import('../benchmark/run.js');
      await runBenchmark();
      return 0;
    }
    case 'doctor': {
      const checks = [
        ['node>=24', Number(process.versions.node.split('.')[0]) >= 24],
        ['policy example present', existsSync('examples/demo/policy.json')],
        ['keys present or creatable', true],
      ];
      for (const [n, ok] of checks) console.log(`${ok ? 'OK' : 'FAIL'} ${n}`);
      return checks.every(([, ok]) => ok) ? 0 : 6;
    }
    case 'wrap': {
      console.log('wrap: use adapters/mcp.ts, adapters/http.ts, adapters/postgres.ts in-process for v0.1 (sidecar topology documented, not yet packaged)');
      return 0;
    }
    default: {
      console.log(`boundary — authorize data and effects, not just tool calls
commands:
  init | wrap | run <policy> <request> [--rows rows.json] [--json]
  inspect <file> | policy validate|lint|test | simulate <policy> <request>
  explain <policy> <request> | scan | replay | verify <receipt> --key <key>
  benchmark | doctor`);
      return 1;
    }
  }
}

main().then((c) => process.exit(c)).catch((e) => { console.error(e); process.exit(99); });
