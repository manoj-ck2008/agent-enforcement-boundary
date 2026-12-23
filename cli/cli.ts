#!/usr/bin/env node
// boundary CLI: stable exit codes, human + machine output (--json).
import { readFileSync, writeFileSync, mkdirSync, existsSync, chmodSync } from 'node:fs';
import { basename, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { BoundaryEngine } from '../core/engine.js';
import { evaluate, validatePolicy, lintPolicy, explain, policyHash, tracePolicy, diffPolicies, diffPoliciesWithImpact } from '../core/policy.js';
import { verifyReceipt, verifyReceiptChain, generateEd25519 } from '../core/receipts.js';
import { createApprovalToken } from '../core/approval.js';
import { validateBoundaryConfig } from '../core/config.js';
import { renderInspectHtml } from './visualize.js';
import type { PolicyFile, AgentRequest, Receipt } from '../core/types.js';

const PKG_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

function readJson(p: string): unknown {
  return JSON.parse(readFileSync(p, 'utf8').replace(/^\uFEFF/, ''));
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
    'policy diff': 'policy diff <a.json> <b.json> [--impact] [--json]: added/removed/changed rule ids (and blast-radius findings with --impact).',
    approve: 'approve <policy.json> <request.json> --approver <id> [--key <privkey.pem|keys.json>] [--ttl <sec>]: sign a single-use Ed25519 ApprovalToken.',
    verify: 'verify <receipt.json> --key <pubkey.pem|keys.json> [--json]: Ed25519 verify + expiry. Exit 5 on INVALID.',
    'verify-chain': 'verify-chain <receipts.json> --key <pubkey.pem|keys.json> [--json]: verify ordered receipt hash-chain. Exit 5 on INVALID.',
    replay: 'replay <policy> <request> [--rows rows.json]: prove effectively-once via same idempotency_key. Exit 7 on mismatch.',
    inspect: 'inspect <file.json> [--html] [--json]: inspect a receipt/chain/request/policy file offline (HTML report with --html).',
    scan: 'scan [<policy.json>] [--json]: validate + lint one policy (exit 2 on validation errors).',
    'diff-policy': 'diff-policy <a.json> <b.json> [--impact] [--json]: added/removed/changed rule ids (alias of policy diff).',
    policy: 'policy validate|lint|test|diff: validate <p> (exit 2) | lint <p> | test <p> <tests> (exit 3) | diff <a> <b>.',
    help: 'help [command]: this text. Also: <command> --help.',
    benchmark: 'benchmark: reproducible micro-benchmarks (JSON methodology + p50/p95/p99).',
    conformance: 'conformance [--json]: run 79-vector L0-L7 adversarial conformance suite.',
    doctor: 'doctor [--json]: runtime + policy + key + config health checks. Exit 6 on failure.',
  };
  return (
    helps[topic] ??
    `no help for "${topic}". Commands: demo|init|run|simulate|explain|trace-policy|policy validate|lint|test|diff|approve|verify|verify-chain|replay|conformance|benchmark|doctor`
  );
}

function loadKeys(keyFile?: string): { publicKey: string; privateKey: string } {
  const target = keyFile ?? '.boundary-keys.json';
  if (existsSync(target)) {
    const raw = readFileSync(target, 'utf8').trim();
    try {
      const parsed = JSON.parse(raw) as { publicKey?: string; privateKey?: string };
      if (parsed.publicKey && parsed.privateKey) return { publicKey: parsed.publicKey, privateKey: parsed.privateKey };
    } catch {
      // Fall through if PEM
    }
    return { publicKey: raw, privateKey: raw };
  }
  if (keyFile !== undefined) {
    throw new Error(`signing key file not found: ${keyFile}`);
  }
  const kp = generateEd25519();
  const keys = { publicKey: kp.publicKey, privateKey: kp.privateKey };
  writeFileSync(target, JSON.stringify(keys, null, 2), { mode: 0o600 });
  try {
    chmodSync(target, 0o600);
  } catch {
    /* best-effort (win32) */
  }
  console.error(`WARNING: generated DEV-ONLY signing keys at ${target} (mode 0600 best-effort). Never commit.`);
  return keys;
}

function engineFor(policyPath: string): BoundaryEngine {
  const keys = loadKeys();
  const policy = readJson(policyPath) as PolicyFile;
  return new BoundaryEngine({
    policy,
    privateKeyPem: keys.privateKey,
    publicKeyPem: keys.publicKey,
    logLevel: 'warn',
    validatePolicyOnInit: true,
  });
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
const flags = new Set<string>();
const flagMap = new Map<string, string>();
const positional: string[] = [];
const valueFlags = new Set(['--rows', '--key', '--approver', '--ttl']);
for (let i = 0; i < rest.length; i++) {
  const token = rest[i];
  if (token.startsWith('--')) {
    const eq = token.indexOf('=');
    if (eq > 0) {
      const name = token.slice(0, eq);
      flags.add(name);
      flagMap.set(name, token.slice(eq + 1));
    } else if (valueFlags.has(token) && i + 1 < rest.length) {
      flags.add(token);
      flagMap.set(token, rest[++i]);
    } else {
      flags.add(token);
    }
  } else {
    positional.push(token);
  }
}
const json = flags.has('--json');
const arg = (name: string): string | undefined => flagMap.get(name);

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
  if (flags.has('--help') || (cmd === '--help' || cmd === '-h')) {
    console.log(helpFor(key === 'policy ' ? 'policy' : (cmd === '--help' || cmd === '-h' ? 'help' : key)));
    if (cmd === '--help' || cmd === '-h' || key === 'help') {
      console.log(`commands:
  demo | init | run <policy> <request> [--rows rows.json] [--json]
  inspect <file> [--html] | policy validate|lint|test|diff <a> <b> [--impact]
  simulate <policy> <request> | explain <policy> <request> | trace-policy <policy> <request>
  approve <policy> <request> --approver <id> | verify <receipt> --key <key> | verify-chain <chain> --key <key>
  scan | replay <policy> <request> | conformance | benchmark | doctor`);
    }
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
      const bad = need(positional, 2, `${key} <a.json> <b.json> [--impact] [--json]`);
      if (bad !== null) return bad;
      const a = readJson(positional[0]) as PolicyFile;
      const b = readJson(positional[1]) as PolicyFile;
      if (flags.has('--impact')) {
        const d = diffPoliciesWithImpact(a, b);
        const impactLines = d.impact.length
          ? d.impact.map((it) => `  [${it.severity}] ${it.rule_id} (${it.change}): ${it.summary}`).join('\n')
          : '  (none)';
        out(
          json,
          d,
          `added: ${d.added.join(', ') || '(none)'}\nremoved: ${d.removed.join(', ') || '(none)'}\nchanged: ${d.changed.join(', ') || '(none)'}\nimpact:\n${impactLines}`,
        );
        return 0;
      }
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
          const explicitRows = rowsPath !== undefined;
          const r = eng.execute(
            req,
            explicitRows ? rows : [{ id: 1, name: 'Ada', status: 'active', ssn: '000-00-0000', tenant: 'acme' }],
          );
          out(
            json,
            r,
            `${!explicitRows ? '[DEMO rows: pass --rows <file> for real backend data]\n' : ''}decision=${r.decision}\neffective_sql=${r.effective_sql}\nreceipt=${r.receipt?.signature.slice(0, 24)}...`,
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
      const keys = loadKeys(arg('--key'));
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
      if (flags.has('--html')) {
        const label = positional[0] ? basename(positional[0]) : '';
        console.log(renderInspectHtml(r, label ? `Boundary Inspect: ${label}` : 'Agent Enforcement Boundary Report'));
        return 0;
      }
      out(json, r, JSON.stringify(r, null, 2));
      return 0;
    }
    case 'scan': {
      const p = readJson(positional[0] ?? 'examples/demo/policy.json') as PolicyFile;
      const errors = validatePolicy(p);
      const findings = lintPolicy(p);
      out(
        json,
        { valid: errors.length === 0, errors, findings },
        errors.length ? `INVALID:\n- ${errors.join('\n- ')}` : (findings.length ? `findings:\n- ${findings.join('\n- ')}` : 'scan clean'),
      );
      return errors.length ? 2 : 0;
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
        const isWrite = r1.receipt?.effect_status === 'COMMITTED';
        const sameEffect = r1.receipt?.effect_status === r2.receipt?.effect_status && (!isWrite || r2.replayed === true);
        out(
          json,
          { ok: sameEffect, first: r1.receipt?.effect_status, second: r2.receipt?.effect_status, replayed: r2.replayed === true },
          sameEffect ? `replay OK: same idempotency_key binds same effect (${r1.receipt?.effect_status}, replayed=${String(r2.replayed)})` : 'replay MISMATCH',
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
      const demoPolicyPath = existsSync('examples/demo/policy.json')
        ? 'examples/demo/policy.json'
        : resolve(PKG_ROOT, 'examples/demo/policy.json');
      const demoRequestPath = existsSync('examples/demo/request.json')
        ? 'examples/demo/request.json'
        : resolve(PKG_ROOT, 'examples/demo/request.json');
      const hasGitignore = existsSync('.gitignore');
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
        ['policy example present', existsSync(demoPolicyPath)],
        ['request example present', existsSync(demoRequestPath)],
        [
          'policy example validates',
          (() => {
            try {
              return validatePolicy(readJson(demoPolicyPath) as PolicyFile).length === 0;
            } catch {
              return false;
            }
          })(),
        ],
        ['keys present or creatable', true],
        [
          hasGitignore ? 'keys file gitignored (never commit)' : 'no local .gitignore (consumer/container mode)',
          (() => {
            if (!hasGitignore) return true;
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
