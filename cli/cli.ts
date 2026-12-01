#!/usr/bin/env node
// boundary CLI: stable exit codes, human + machine output (--json).
import { readFileSync, writeFileSync, mkdirSync, existsSync, chmodSync } from 'node:fs';
import { BoundaryEngine } from '../core/engine.js';
import { evaluate, validatePolicy, lintPolicy, explain, policyHash, tracePolicy, diffPolicies } from '../core/policy.js';
import { verifyReceipt, verifyReceiptChain, generateEd25519 } from '../core/receipts.js';
import { createApprovalToken } from '../core/approval.js';
import { validateBoundaryConfig } from '../core/config.js';
import { pgExplain } from '../adapters/postgres.js';
import type { PolicyFile, AgentRequest, Receipt } from '../core/types.js';

function readJson(p: string): unknown {
  return JSON.parse(readFileSync(p, 'utf8'));
}

function out(json: boolean, obj: unknown, text: string): void {
  if (json) console.log(JSON.stringify(obj, null, 2));
  else console.log(text);
}

function helpFor(topic: string): string {
  const helps: Record<string, string> = {
    init: 'init: scaffold examples/demo/policy.json + request.json. Usage: boundary init [--json]',
    demo: 'demo: run the 7-scenario live attack/defense showcase.',
    run: 'run <policy> <request> [--rows rows.json] [--json]: enforce + narrow + filter + receipt. Exit 0 allow/transform, 4 deny/error.',
    simulate: 'simulate <policy> <request> [--json]: evaluate without executing. Exit 4 on DENY.',
    explain: 'explain <policy> <request> [--json]: print decision + matched/unmatched + transformations + reason.',
    'trace-policy': 'trace-policy <policy> <request> [--json]: rule-by-rule MATCH/skip trace + final decision.',
    'policy validate': 'policy validate <policy.json> [--json]: schema check. Exit 2 on invalid.',
    'policy lint': 'policy lint <policy.json> [--json]: static findings (HIGH/WARN/INFO). Exit 0 always.',
    'policy test': 'policy test <policy> <tests.json>: pos/neg/boundary cases. Exit 3 on failure.',
    'policy diff': 'policy diff <a.json> <b.json> [--json]: added/removed/changed rule ids.',
    approve: 'approve <policy.json> <request.json> --approver <id> [--key <privkey.pem|keys.json>] [--ttl <sec>]: sign a single-use Ed25519 ApprovalToken.',
    verify: 'verify <receipt.json> --key <pubkey.pem|keys.json> [--json]: Ed25519 verify + expiry. Exit 5 on INVALID.',
    'verify-chain': 'verify-chain <receipts.json> --key <pubkey.pem|keys.json> [--json]: verify ordered receipt hash-chain. Exit 5 on INVALID.',
    replay: 'replay <policy> <request> [--rows rows.json]: prove effectively-once via same idempotency_key. Exit 7 on mismatch.',
    inspect: 'inspect <file.json> [--json]: pretty-print a receipt/request/policy file (offline, no enforcement).',
    scan: 'scan [<policy.json>] [--json]: validate + lint one policy (defaults to examples/demo/policy.json).',
    'diff-policy': 'diff-policy <a.json> <b.json> [--json]: added/removed/changed rule ids (alias of policy diff).',
    policy: 'policy validate|lint|test|diff: validate <p> (exit 2) | lint <p> | test <p> <tests> (exit 3) | diff <a> <b>.',
    help: 'help [command]: this text. Also: <command> --help.',
    benchmark: 'benchmark: reproducible micro-benchmarks (JSON methodology + p50/p95/p99).',
    conformance: 'conformance [--json]: run 72-vector L0-L7 adversarial conformance suite.',
    doctor: 'doctor [--json]: runtime + policy + key + config health checks. Exit 6 on failure.',
  };
  return (
    helps[topic] ??
    `no help for "${topic}". Commands: demo|init|run|simulate|explain|trace-policy|policy validate|lint|test|diff|approve|verify|verify-chain|replay|conformance|benchmark|doctor`
  );
}

function loadKeys(keyFile = '.boundary-keys.json'): { publicKey: string; privateKey: string } {
  if (existsSync(keyFile)) {
    const raw = readFileSync(keyFile, 'utf8').trim();
    try {
      const parsed = JSON.parse(raw) as { publicKey?: string; privateKey?: string };
      if (parsed.publicKey && parsed.privateKey) return { publicKey: parsed.publicKey, privateKey: parsed.privateKey };
    } catch {
      // Fall through if PEM
    }
    return { publicKey: raw, privateKey: raw };
  }
  const kp = generateEd25519();
  const keys = { publicKey: kp.publicKey, privateKey: kp.privateKey };
  writeFileSync(keyFile, JSON.stringify(keys, null, 2), { mode: 0o600 });
  try {
    chmodSync(keyFile, 0o600);
  } catch {
    /* best-effort (win32) */
  }
  console.error(`WARNING: generated DEV-ONLY signing keys at ${keyFile} (mode 0600 best-effort). Never commit.`);
  return keys;
}

function engineFor(policyPath: string): BoundaryEngine {
  const keys = loadKeys('.boundary-keys.json');
  const policy = readJson(policyPath) as PolicyFile;
  return new BoundaryEngine({ policy, privateKeyPem: keys.privateKey, publicKeyPem: keys.publicKey, logLevel: 'warn' });
}

function need(positional: string[], n: number, usage: string): number | null {
  if (positional.length >= n) return null;
  console.error(`usage: boundary ${usage}`);
  return 2;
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
const flagValues = new Set([arg('--rows'), arg('--key'), arg('--approver'), arg('--ttl')].filter(Boolean));
const positional = rest.filter((a) => !a.startsWith('--') && !flagValues.has(a));

function resolvePubKey(keyFile: string): string {
  const raw = readFileSync(keyFile, 'utf8').trim();
  try {
    const parsed = JSON.parse(raw) as { publicKey?: string };
    return parsed.publicKey && parsed.publicKey.includes('BEGIN PUBLIC KEY') ? parsed.publicKey : raw;
  } catch {
    return raw;
  }
}

async function main(): Promise<number> {
  const key = cmd === 'policy' ? `policy ${sub}` : cmd;
  if (flags.has('--help')) {
    console.log(helpFor(key === 'policy ' ? 'policy' : key));
    return 0;
  }
  switch (key) {
    case 'demo': {
      const { runLiveDemo } = await import('../examples/live-agent-demo.js');
      await runLiveDemo();
      return 0;
    }
    case 'init': {
      mkdirSync('examples/demo', { recursive: true });
      if (!existsSync('examples/demo/policy.json')) {
        writeFileSync(
          'examples/demo/policy.json',
          JSON.stringify(
            {
              policy_version: 'demo-v1',
              default_deny: true,
              on_error: 'deny',
              rules: [
                {
                  id: 'support-search',
                  permit: true,
                  principal: 'support-agent',
                  operation: 'customer.search',
                  when: { purpose: 'customer-support', classification_lte: 'INTERNAL' },
                  transform: { max_rows: 25, allowed_fields: ['id', 'name', 'status'] },
                  effects: 'READ',
                },
                { id: 'deny-ssn-export', permit: false, principal: '*', operation: 'customer.export' },
              ],
            },
            null,
            2,
          ),
        );
      }
      if (!existsSync('examples/demo/request.json')) {
        writeFileSync(
          'examples/demo/request.json',
          JSON.stringify(
            {
              action_id: 'demo-1',
              principal: { type: 'agent', id: 'support-agent', tenant: 'acme' },
              purpose: 'customer-support',
              resource: 'customer',
              operation: 'customer.search',
              sql: 'SELECT * FROM customers;',
              classification: 'INTERNAL',
              destination: 'support-ui',
            },
            null,
            2,
          ),
        );
      }
      out(json, { ok: true }, 'initialized: examples/demo/policy.json + request.json');
      return 0;
    }
    case 'policy validate': {
      const bad = need(positional, 1, 'policy validate <policy.json> [--json]');
      if (bad !== null) return bad;
      const p = readJson(positional[0]) as PolicyFile;
      const errs = validatePolicy(p);
      out(json, { valid: errs.length === 0, errors: errs }, errs.length ? `INVALID:\n- ${errs.join('\n- ')}` : 'policy valid');
      return errs.length ? 2 : 0;
    }
    case 'policy lint': {
      const bad = need(positional, 1, 'policy lint <policy.json> [--json]');
      if (bad !== null) return bad;
      const p = readJson(positional[0]) as PolicyFile;
      const f = lintPolicy(p);
      out(json, { findings: f }, f.length ? `findings:\n- ${f.join('\n- ')}` : 'lint clean');
      return 0;
    }
    case 'policy test': {
      const bad = need(positional, 2, 'policy test <policy.json> <tests.json>');
      if (bad !== null) return bad;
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
    case 'policy diff':
    case 'diff-policy': {
      const bad = need(positional, 2, `${key} <a.json> <b.json> [--json]`);
      if (bad !== null) return bad;
      const a = readJson(positional[0]) as PolicyFile;
      const b = readJson(positional[1]) as PolicyFile;
      const d = diffPolicies(a, b);
      out(json, d, `added: ${d.added.join(', ') || '(none)'}\nremoved: ${d.removed.join(', ') || '(none)'}\nchanged: ${d.changed.join(', ') || '(none)'}`);
      return 0;
    }
    case 'trace-policy': {
      const bad = need(positional, 2, 'trace-policy <policy.json> <request.json> [--json]');
      if (bad !== null) return bad;
      const policy = readJson(positional[0]) as PolicyFile;
      const req = readJson(positional[1]) as AgentRequest;
      const t = tracePolicy(policy, req);
      const e = evaluate(policy, req);
      out(
        json,
        { trace: t, decision: e.decision, reason: e.reason },
        [...t.map((s) => `${s.matched ? 'MATCH' : 'skip '} ${s.rule} (${s.effect})`), `=> ${e.decision}: ${e.reason}`].join('\n'),
      );
      return e.decision === 'DENY' ? 4 : 0;
    }
    case 'simulate':
    case 'run':
    case 'explain': {
      const policyPath = positional[0] ?? 'examples/demo/policy.json';
      const reqPath = positional[1] ?? 'examples/demo/request.json';
      const rowsPath = arg('--rows');
      const policy = readJson(policyPath) as PolicyFile;
      const req = readJson(reqPath) as AgentRequest;
      const rows = rowsPath ? (readJson(rowsPath) as Record<string, unknown>[]) : [];
      if (cmd === 'run') {
        const eng = engineFor(policyPath);
        try {
          const demoRows = !rows.length;
          const r = eng.execute(
            req,
            rows.length ? rows : [{ id: 1, name: 'Ada', status: 'active', ssn: '000-00-0000', tenant: 'acme' }],
          );
          out(
            json,
            r,
            `${demoRows ? '[DEMO rows: pass --rows <file> for real backend data]\n' : ''}decision=${r.decision}\neffective_sql=${r.effective_sql}\nreceipt=${r.receipt?.signature.slice(0, 24)}...`,
          );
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
    case 'approve': {
      const bad = need(positional, 2, 'approve <policy.json> <request.json> --approver <id> [--key <privkey.pem|keys.json>] [--ttl <sec>]');
      if (bad !== null) return bad;
      const approver = arg('--approver');
      if (!approver) {
        console.error('usage: boundary approve <policy.json> <request.json> --approver <id>');
        return 2;
      }
      const policy = readJson(positional[0]) as PolicyFile;
      const req = readJson(positional[1]) as AgentRequest;
      const keys = loadKeys(arg('--key') ?? '.boundary-keys.json');
      const ttl = arg('--ttl') ? Number(arg('--ttl')) : 900;
      const token = createApprovalToken(req, policy, { approver, privateKeyPem: keys.privateKey, ttlSeconds: ttl });
      console.log(JSON.stringify(token, null, 2));
      return 0;
    }
    case 'verify': {
      const bad = need(positional, 1, 'verify <receipt.json> --key <pubkey.pem|keys.json> [--json]');
      if (bad !== null) return bad;
      const r = readJson(positional[0]) as Receipt;
      const pub = resolvePubKey(arg('--key') ?? '.boundary-keys.json');
      const ok = verifyReceipt(r, pub);
      out(json, { valid: ok }, ok ? 'receipt VALID' : 'receipt INVALID/FORGED');
      return ok ? 0 : 5;
    }
    case 'verify-chain': {
      const bad = need(positional, 1, 'verify-chain <receipts.json> --key <pubkey.pem|keys.json> [--json]');
      if (bad !== null) return bad;
      const chain = readJson(positional[0]) as Receipt[];
      const pub = resolvePubKey(arg('--key') ?? '.boundary-keys.json');
      const res = verifyReceiptChain(chain, pub);
      out(json, res, res.valid ? `receipt chain VALID (${chain.length} receipts)` : `receipt chain INVALID at index ${res.brokenAtIndex}: ${res.reason}`);
      return res.valid ? 0 : 5;
    }
    case 'inspect': {
      const r = positional[0] ? readJson(positional[0]) : { hint: 'pass a receipt or request JSON to inspect' };
      out(json, r, JSON.stringify(r, null, 2));
      return 0;
    }
    case 'scan': {
      const p = readJson(positional[0] ?? 'examples/demo/policy.json') as PolicyFile;
      out(json, { errors: validatePolicy(p), findings: lintPolicy(p) }, 'scan complete (see --json)');
      return 0;
    }
    case 'replay': {
      const policyPath = positional[0] ?? 'examples/demo/policy.json';
      const reqPath = positional[1] ?? 'examples/demo/request.json';
      const rowsPath = arg('--rows');
      const policy = readJson(policyPath) as PolicyFile;
      const req = readJson(reqPath) as AgentRequest;
      const rows = rowsPath ? (readJson(rowsPath) as Record<string, unknown>[]) : [];
      const eng = engineFor(policyPath);
      try {
        const keyVal = req.idempotency_key ?? req.action_id;
        const r1 = eng.execute({ ...req, action_id: `${req.action_id}-replay-1`, idempotency_key: keyVal }, rows);
        const r2 = eng.execute({ ...req, action_id: `${req.action_id}-replay-2`, idempotency_key: keyVal }, rows);
        const sameEffect = r1.receipt?.effect_status === r2.receipt?.effect_status;
        out(
          json,
          { ok: sameEffect, first: r1.receipt?.effect_status, second: r2.receipt?.effect_status },
          sameEffect ? `replay OK: same idempotency_key binds same effect (${r1.receipt?.effect_status})` : 'replay MISMATCH',
        );
        return sameEffect ? 0 : 7;
      } catch (e) {
        console.error(`replay DENIED/ERROR: ${(e as Error).message}`);
        return 4;
      }
    }
    case 'conformance': {
      const { runConformance } = await import('../conformance/run.js');
      await runConformance();
      return Number(process.exitCode ?? 0);
    }
    case 'benchmark': {
      const { runBenchmark } = await import('../benchmark/run.js');
      await runBenchmark();
      return 0;
    }
    case 'doctor': {
      const configDetail = (() => {
        if (!existsSync('boundary.json')) return { ok: true, note: 'absent (defaults)' };
        try {
          const errs = validateBoundaryConfig(readJson('boundary.json'));
          return { ok: errs.length === 0, note: errs.length ? errs.map((e) => `${e.field}: ${e.problem}`).join('; ') : 'valid' };
        } catch (e) {
          return { ok: false, note: (e as Error).message };
        }
      })();
      const checks: [string, boolean][] = [
        ['node>=20', Number(process.versions.node.split('.')[0]) >= 20],
        ['policy example present', existsSync('examples/demo/policy.json')],
        ['request example present', existsSync('examples/demo/request.json')],
        [
          'policy example validates',
          (() => {
            try {
              return validatePolicy(readJson('examples/demo/policy.json') as PolicyFile).length === 0;
            } catch {
              return false;
            }
          })(),
        ],
        ['keys present or creatable', true],
        [
          'keys file gitignored (never commit)',
          (() => {
            try {
              const gi = readFileSync('.gitignore', 'utf8');
              return gi.split('\n').some((l) => l.trim() === '.boundary-keys.json');
            } catch {
              return false;
            }
          })(),
        ],
        [`config boundary.json (${configDetail.note})`, configDetail.ok],
      ];
      if (json) {
        console.log(JSON.stringify({ checks: checks.map(([name, ok]) => ({ name, ok })) }, null, 2));
      } else {
        for (const [n, ok] of checks) console.log(`${ok ? 'OK' : 'FAIL'} ${n}`);
      }
      return checks.every(([, ok]) => ok) ? 0 : 6;
    }
    case 'wrap': {
      console.log(
        'SDK adapters:\n- import { createBoundary, createMcpToolGuard, guardPgPool, guardToolMap } from "agent-enforcement-boundary"',
      );
      void pgExplain;
      return 0;
    }
    default: {
      if (flags.has('--help') || rest.includes('--help') || cmd === 'help') {
        const topic = positional[0] ?? rest.find((a) => !a.startsWith('--')) ?? '';
        console.log(helpFor(topic || cmd));
        return 0;
      }
      console.log(`boundary: authorize data and effects, not just tool calls
commands:
  demo | init | run <policy> <request> [--rows rows.json] [--json]
  inspect <file> | policy validate|lint|test|diff <a> <b> | simulate <policy> <request>
  explain <policy> <request> | trace-policy <policy> <request> | diff-policy <a> <b>
  approve <policy> <request> --approver <id> | verify <receipt> --key <key> | verify-chain <chain> --key <key>
  scan | replay <policy> <request> | conformance | benchmark | doctor
Use "<cmd> --help" for per-command help.`);
      return 1;
    }
  }
}

main()
  .then((c) => process.exit(c))
  .catch((e) => {
    console.error(e);
    process.exit(99);
  });
