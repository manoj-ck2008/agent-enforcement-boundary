import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { filterRows } from '../core/transform.js';
import { EffectLedger, saveLedgerToFile, loadLedgerFromFile } from '../core/effects.js';
import { validateBoundaryConfig, loadBoundaryConfig } from '../core/config.js';
import { generateEd25519 } from '../core/receipts.js';
import { BoundaryEngine } from '../core/engine.js';
import type { PolicyFile } from '../core/types.js';

describe('v0.3 recursive response filtering', () => {
  it('strips nested object leaks', () => {
    const { filtered } = filterRows([{ id: 1, profile: { name: 'a', ssn: 'x' } }], ['id', 'profile', 'name']);
    assert.deepEqual(filtered, [{ id: 1, profile: { name: 'a' } }]);
  });
  it('strips array-of-objects leaks', () => {
    const { filtered } = filterRows([{ id: 1, tags: [{ name: 'a', secret: 1 }, { name: 'b', secret: 2 }] }], ['id', 'tags', 'name']);
    assert.deepEqual(filtered, [{ id: 1, tags: [{ name: 'a' }, { name: 'b' }] }]);
  });
  it('records nested removed paths', () => {
    const { removed } = filterRows([{ id: 1, profile: { ssn: 'x' } }], ['id', 'profile']);
    assert.ok(removed.includes('profile.ssn'), `got ${removed}`);
  });
  it('fail-closed on hostile nesting depth', () => {
    let deep: Record<string, unknown> = { leak: 'x' };
    for (let i = 0; i < 64; i++) deep = { nest: deep };
    const { filtered } = filterRows([deep], ['nest', 'leak']);
    assert.ok(!JSON.stringify(filtered).includes('x'), 'deep leak MUST NOT cross');
  });
  it('flat behavior unchanged', () => {
    assert.deepEqual(filterRows([{ id: 1, ssn: 'x' }], ['id']).filtered, [{ id: 1 }]);
  });
});

describe('v0.3 effect snapshot durability', () => {
  const dir = mkdtempSync(join(tmpdir(), 'boundary-ledger-'));
  const snap = join(dir, 'ledger.json');

  it('round-trip preserves bindings', () => {
    const l = new EffectLedger();
    const a = l.authorize('k1');
    l.reserve(a); l.executed(a); l.verify(a, true); l.commit(a);
    saveLedgerToFile(l, snap);
    const l2 = loadLedgerFromFile(snap);
    const b = l2.authorize('k1');
    assert.equal(b.effect_id, a.effect_id);
    assert.equal(b.stage, 'COMMITTED');
  });
  it('restart hydration binds same effect via engine', () => {
    const kp = generateEd25519();
    // NOTE: capability effects derive from the operation name (…write/send/delete → WRITE).
    const pol: PolicyFile = {
      policy_version: 'snap-v1', rules: [
        { id: 'w', permit: true, principal: 'a', operation: 'notify.send', transform: { max_rows: 1, allowed_fields: ['id'] } },
      ],
    };
    const e1 = new BoundaryEngine({ policy: pol, privateKeyPem: kp.privateKey, effectSnapshotPath: snap });
    const r1 = e1.execute({
      action_id: 's1', principal: { type: 'agent', id: 'a' }, resource: 'notify',
      operation: 'notify.send', classification: 'PUBLIC', idempotency_key: 'snap-key',
    }, []);
    assert.equal(r1.receipt?.effect_status, 'COMMITTED');
    // simulate restart: new engine hydrates from snapshot
    const e2 = new BoundaryEngine({ policy: pol, privateKeyPem: kp.privateKey, effectSnapshotPath: snap });
    assert.equal(e2.effectsPending(), 0);
    const r2 = e2.execute({
      action_id: 's2', principal: { type: 'agent', id: 'a' }, resource: 'notify',
      operation: 'notify.send', classification: 'PUBLIC', idempotency_key: 'snap-key',
    }, []);
    assert.equal(r2.receipt?.effect_status, 'COMMITTED');
    // same idempotency_key MUST bind the same effect_id across the restart (no duplicate)
    const snapRecords = (JSON.parse(readFileSync(snap, 'utf8')) as { records: { idempotency_key: string; effect_id: string }[] }).records;
    const bound = snapRecords.filter((r) => r.idempotency_key === 'snap-key');
    assert.equal(bound.length, 1);
    assert.equal(typeof bound[0].effect_id, 'string');
  });
  it('corrupt snapshot fails closed', () => {
    const bad = join(dir, 'bad.json');
    writeFileSync(bad, '{not json', 'utf8');
    assert.throws(() => loadLedgerFromFile(bad), /not valid JSON|corrupt/);
    writeFileSync(bad, JSON.stringify({ snapshot_version: 999, records: [] }), 'utf8');
    assert.throws(() => loadLedgerFromFile(bad), /version/);
    writeFileSync(bad, JSON.stringify({ snapshot_version: 1, records: [{ junk: true }] }), 'utf8');
    assert.throws(() => loadLedgerFromFile(bad), /required/);
  });
  it('listUncommitted surfaces recovery candidates', () => {
    const l = new EffectLedger();
    l.authorize('pending-1');
    const done = l.authorize('done-1');
    l.reserve(done); l.executed(done); l.verify(done, true); l.commit(done);
    assert.deepEqual(l.listUncommitted().map((r) => r.idempotency_key), ['pending-1']);
  });
  it('cleanup', () => {
    rmSync(dir, { recursive: true, force: true });
  });
});

describe('v0.3 config validation', () => {
  it('valid config passes', () => {
    assert.deepEqual(validateBoundaryConfig({ policy_path: 'examples/demo/policy.json', sinkMax: 'INTERNAL', log_level: 'info' }), []);
  });
  it('missing policy_path reports field/problem/expected/correction', () => {
    const [e] = validateBoundaryConfig({});
    assert.equal(e.field, 'policy_path');
    assert.ok(e.problem && e.expected && e.correction);
  });
  it('bad classification + level + unknown field flagged', () => {
    const errs = validateBoundaryConfig({ policy_path: 'p.json', sinkMax: 'TOP-SECRET', log_level: 'verbose', typo_field: 1 });
    assert.equal(errs.length, 3);
  });
  it('loadBoundaryConfig throws ConfigurationError detail', () => {
    const dir = mkdtempSync(join(tmpdir(), 'boundary-cfg-'));
    const p = join(dir, 'boundary.json');
    writeFileSync(p, JSON.stringify({ sinkMax: 'NOPE' }), 'utf8');
    try {
      loadBoundaryConfig(p);
      assert.fail('must throw');
    } catch (e) {
      assert.match((e as Error).message, /policy_path/);
    }
    writeFileSync(p, '{bad json', 'utf8');
    assert.throws(() => loadBoundaryConfig(p), /valid JSON/);
    rmSync(dir, { recursive: true, force: true });
  });
});
