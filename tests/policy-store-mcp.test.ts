import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  BoundaryEngine,
  BoundaryError,
  JsonFileBoundaryStore,
  MemoryBoundaryStore,
  createApprovalToken,
  createBoundary,
  createMcpToolGuard,
  diffPoliciesWithImpact,
  evaluate,
  generateEd25519,
  hashValue,
  isAttenuated,
  narrowSelect,
  redactObject,
  toOtelAttributes,
  validatePolicy,
  verifyReceipt,
  verifyReceiptChain,
  type Capability,
  type PolicyFile,
} from '../index.js';
import { canonicalize } from '../core/capability.js';
import { filterRows } from '../core/transform.js';
import { validateBoundaryConfig } from '../core/config.js';
import { resolveIdentity } from '../core/identity.js';
import { matchGlob } from '../core/policy.js';

describe('Slice C: Policy predicates (resource/tenant/args/globs), MCP text guard, idempotency UX & BoundaryStore', () => {
  it('matches rules on resource, when.tenant, operation globs, and when.args thresholds', async () => {
    const approverKp = generateEd25519('app-1');
    const policy: PolicyFile = {
      policy_version: 'predicates-v1',
      default_deny: true,
      on_error: 'deny',
      rules: [
        {
          id: 'high-value-refund-approval',
          permit: true,
          principal: 'support-agent',
          resource: 'mcp-*',
          operation: 'billing.*',
          when: {
            tenant: 'acme',
            purpose: 'customer-support',
            args: { amount: { gt: 100 } },
          },
          require_approval: true,
          effects: 'PAY',
        },
        {
          id: 'low-value-refund-allow',
          permit: true,
          principal: 'support-agent',
          resource: 'mcp-*',
          operation: 'billing.*',
          when: {
            tenant: 'acme',
            purpose: 'customer-support',
            args: { amount: { lte: 100 } },
          },
          effects: 'PAY',
        },
      ],
    };

    const boundary = createBoundary({
      policy,
      approvalPublicKeyPem: approverKp.publicKey,
    });

    // 1. amount <= 100 succeeds without approval
    const small = await boundary.guardTool(
      { tool: 'billing.refund', principal: 'support-agent', tenant: 'acme', purpose: 'customer-support', args: { amount: 50 } },
      async () => ({ ok: true, amount: 50 }),
    );
    assert.deepEqual(small.data, { ok: true, amount: 50 });

    // 2. Wrong tenant denied by when.tenant
    await assert.rejects(
      () =>
        boundary.guardTool(
          { tool: 'billing.refund', principal: 'support-agent', tenant: 'other-corp', purpose: 'customer-support', args: { amount: 50 } },
          async () => ({ ok: true }),
        ),
      (e: unknown) => e instanceof BoundaryError && e.code === 'AuthorizationDenied',
    );

    // 3. amount > 100 requires approval
    await assert.rejects(
      () =>
        boundary.guardTool(
          { tool: 'billing.refund', principal: 'support-agent', tenant: 'acme', purpose: 'customer-support', args: { amount: 250 } },
          async () => ({ ok: true }),
        ),
      (e: unknown) => e instanceof BoundaryError && e.code === 'AuthorizationDenied',
    );

    // 4. amount > 100 succeeds with valid ApprovalToken
    const tok = createApprovalToken(
      {
        action_id: 'ap-1',
        principal: { type: 'agent', id: 'support-agent', tenant: 'acme' },
        purpose: 'customer-support',
        resource: 'mcp-tool',
        operation: 'billing.refund',
        args: { amount: 250 },
      },
      policy,
      { approver: 'lead@acme.com', privateKeyPem: approverKp.privateKey },
    );
    const big = await boundary.guardTool(
      {
        tool: 'billing.refund',
        principal: 'support-agent',
        tenant: 'acme',
        purpose: 'customer-support',
        args: { amount: 250 },
        approval_token: tok,
      },
      async () => ({ ok: true, amount: 250 }),
    );
    assert.deepEqual(big.data, { ok: true, amount: 250 });
  });

  it('blocks non-JSON plain-text MCP payloads when allowed_fields is enforced unless nonJsonTextPolicy=allow', async () => {
    const policy: PolicyFile = {
      policy_version: 'mcp-text-v1',
      default_deny: true,
      on_error: 'deny',
      rules: [
        {
          id: 'search',
          permit: true,
          principal: 'support-agent',
          operation: 'customer.search',
          transform: { max_rows: 10, allowed_fields: ['id', 'name'] },
          effects: 'READ',
        },
      ],
    };

    const boundary = createBoundary({ policy });
    const strictGuard = createMcpToolGuard(boundary, () => ({ principal: 'support-agent', tenant: 'acme' }));

    await assert.rejects(
      () =>
        strictGuard({ params: { name: 'customer.search', arguments: {} } }, async () => ({
          content: [{ type: 'text', text: 'Customer id=1, SSN=123-45-6789' }],
        })),
      (e: unknown) => e instanceof BoundaryError && e.code === 'DataPolicyError',
    );

    const optInGuard = createMcpToolGuard(boundary, () => ({ principal: 'support-agent', tenant: 'acme' }), {
      nonJsonTextPolicy: 'allow',
    });
    const ok = await optInGuard({ params: { name: 'customer.search', arguments: {} } }, async () => ({
      content: [{ type: 'text', text: 'Customer id=1, name=Ada' }],
    }));
    assert.equal(ok.content[0].text, 'Customer id=1, name=Ada');
  });

  it('does not silently swallow repeated WRITE tool calls when idempotency_key is omitted', async () => {
    const policy: PolicyFile = {
      policy_version: 'write-ux-v1',
      default_deny: true,
      on_error: 'deny',
      rules: [
        { id: 'slack', permit: true, principal: 'bot', operation: 'slack.send', effects: 'SEND' },
      ],
    };
    const boundary = createBoundary({ policy });
    let calls = 0;

    await boundary.guardTool({ tool: 'slack.send', principal: 'bot', args: { text: 'ping' } }, async () => {
      calls++;
      return { ok: true };
    });
    await boundary.guardTool({ tool: 'slack.send', principal: 'bot', args: { text: 'ping' } }, async () => {
      calls++;
      return { ok: true };
    });
    assert.equal(calls, 2);

    // Explicit idempotency_key still deduplicates strictly once
    let keyCalls = 0;
    await boundary.guardTool(
      { tool: 'slack.send', principal: 'bot', idempotency_key: 'msg-1', args: { text: 'ping' } },
      async () => {
        keyCalls++;
        return { ok: true };
      },
    );
    const replay = await boundary.guardTool(
      { tool: 'slack.send', principal: 'bot', idempotency_key: 'msg-1', args: { text: 'ping' } },
      async () => {
        keyCalls++;
        return { ok: true };
      },
    );
    assert.equal(keyCalls, 1);
    assert.equal(replay.replayed, true);
  });

  it('JsonFileBoundaryStore persists effects, consumed approval nonces, and receipt chain head across restarts', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'aeb-store-'));
    const storePath = join(dir, 'boundary-store.json');
    try {
      const kp = generateEd25519('store-k1');
      const approverKp = generateEd25519('app-k1');
      const policy: PolicyFile = {
        policy_version: 'store-v1',
        default_deny: true,
        on_error: 'deny',
        rules: [
          {
            id: 'refund',
            permit: true,
            principal: 'support-agent',
            operation: 'billing.refund',
            require_approval: true,
            effects: 'PAY',
          },
          {
            id: 'ping',
            permit: true,
            principal: 'support-agent',
            operation: 'ticket.ping',
            effects: 'READ',
          },
        ],
      };

      const tok = createApprovalToken(
        {
          action_id: 'ap-store',
          principal: { type: 'agent', id: 'support-agent', tenant: 'acme' },
          resource: 'mcp-tool',
          operation: 'billing.refund',
          args: { amount: 40 },
        },
        policy,
        { approver: 'lead@acme.com', privateKeyPem: approverKp.privateKey },
      );

      // Instance 1
      const store1 = new JsonFileBoundaryStore(storePath);
      const b1 = createBoundary({
        policy,
        privateKeyPem: kp.privateKey,
        publicKeyPem: kp.publicKey,
        approvalPublicKeyPem: approverKp.publicKey,
        store: store1,
      });
      const r0 = (
        await b1.guardTool(
          { tool: 'billing.refund', principal: 'support-agent', tenant: 'acme', idempotency_key: 'ref-1', args: { amount: 40 }, approval_token: tok },
          async () => ({ refundId: 'rf_1' }),
        )
      ).receipt;
      assert.equal(r0.sequence, 0);
      assert.equal(r0.prev_receipt_hash, null);

      // Restart: Instance 2 reading same JsonFileBoundaryStore
      const store2 = new JsonFileBoundaryStore(storePath);
      const b2 = createBoundary({
        policy,
        privateKeyPem: kp.privateKey,
        publicKeyPem: kp.publicKey,
        approvalPublicKeyPem: approverKp.publicKey,
        store: store2,
      });

      // 1. Consumed approval_id is STILL blocked after restart
      await assert.rejects(
        () =>
          b2.guardTool(
            { tool: 'billing.refund', principal: 'support-agent', tenant: 'acme', idempotency_key: 'ref-2', args: { amount: 40 }, approval_token: tok },
            async () => ({ refundId: 'rf_2' }),
          ),
        (e: unknown) => e instanceof BoundaryError && e.code === 'AuthorizationDenied',
      );

      // 2. Receipt sequence continues monotonically (sequence=1, linked to r0) across restart!
      const r1 = (
        await b2.guardTool(
          { tool: 'ticket.ping', principal: 'support-agent', tenant: 'acme' },
          async () => ({ ok: true }),
        )
      ).receipt;
      assert.equal(r1.sequence, 1);
      assert.equal(verifyReceiptChain([r0, r1], kp.publicKey).valid, true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('Capability Attenuation (I3) partial-drop & monotonicity', () => {
  const baseParent: Capability = {
    capability_version: '1',
    id: 'parent-cap',
    principal: { type: 'agent', id: 'agent-a' },
    purpose: { id: 'customer-support' },
    resource: { type: 'customer', scope: { tenant: 'acme' } },
    operation: { type: 'customer.search' },
    constraints: {
      allowed_fields: ['id', 'name', 'email', 'ssn'],
      allowed_filter_fields: ['id', 'name'],
      denied_fields: ['password_hash'],
      mask_fields: ['ssn'],
      max_rows: 10,
    },
    data_policy: { maximum_classification: 'INTERNAL' },
    effects: { type: 'READ' },
    temporal: {
      not_before: '2026-01-01T00:00:00Z',
      not_after: '2026-12-31T00:00:00Z',
    },
  };

  it('rejects dropping temporal bounds, unparseable timestamps, or inverted windows', () => {
    assert.equal(
      isAttenuated(
        { ...baseParent, id: 'drop-not-after', temporal: { not_before: '2026-02-01T00:00:00Z' } },
        baseParent,
      ),
      false,
    );
    assert.equal(
      isAttenuated(
        { ...baseParent, id: 'drop-not-before', temporal: { not_after: '2026-06-01T00:00:00Z' } },
        baseParent,
      ),
      false,
    );
    assert.equal(
      isAttenuated(
        { ...baseParent, id: 'bad-not-after', temporal: { not_before: '2026-02-01T00:00:00Z', not_after: 'not-a-date' } },
        baseParent,
      ),
      false,
    );
    assert.equal(
      isAttenuated(
        { ...baseParent, id: 'bad-not-before', temporal: { not_before: 'bogus', not_after: '2026-06-01T00:00:00Z' } },
        baseParent,
      ),
      false,
    );
    assert.equal(
      isAttenuated(
        { ...baseParent, id: 'inverted-window', temporal: { not_before: '2026-07-01T00:00:00Z', not_after: '2026-06-01T00:00:00Z' } },
        baseParent,
      ),
      false,
    );
    assert.equal(
      isAttenuated(
        { ...baseParent, id: 'valid-narrow', temporal: { not_before: '2026-02-01T00:00:00Z', not_after: '2026-06-01T00:00:00Z' } },
        baseParent,
      ),
      true,
    );
  });

  it('rejects dropping or altering resource.scope keys and allows extra narrowing keys', () => {
    assert.equal(
      isAttenuated({ ...baseParent, id: 'drop-scope-empty', resource: { type: 'customer', scope: {} } }, baseParent),
      false,
    );
    assert.equal(
      isAttenuated({ ...baseParent, id: 'drop-scope-undef', resource: { type: 'customer' } }, baseParent),
      false,
    );
    assert.equal(
      isAttenuated({ ...baseParent, id: 'drop-tenant-add-region', resource: { type: 'customer', scope: { region: 'us' } } }, baseParent),
      false,
    );
    assert.equal(
      isAttenuated({ ...baseParent, id: 'narrow-scope', resource: { type: 'customer', scope: { tenant: 'acme', region: 'us' } } }, baseParent),
      true,
    );
  });

  it('rejects dropping purpose', () => {
    const { purpose: _p, ...withoutPurpose } = baseParent;
    void _p;
    assert.equal(isAttenuated({ ...withoutPurpose, id: 'drop-purpose' }, baseParent), false);
    assert.equal(isAttenuated({ ...baseParent, id: 'empty-purpose', purpose: { id: '' } }, baseParent), false);
  });

  it('enforces monotonicity on denied_fields, mask_fields, and allowed_filter_fields', () => {
    assert.equal(
      isAttenuated(
        {
          ...baseParent,
          id: 'drop-denied',
          constraints: { ...baseParent.constraints, denied_fields: [] },
        },
        baseParent,
      ),
      false,
    );
    assert.equal(
      isAttenuated(
        {
          ...baseParent,
          id: 'drop-mask',
          constraints: { ...baseParent.constraints, mask_fields: undefined },
        },
        baseParent,
      ),
      false,
    );
    assert.equal(
      isAttenuated(
        {
          ...baseParent,
          id: 'drop-filter-fields',
          constraints: { ...baseParent.constraints, allowed_filter_fields: undefined },
        },
        baseParent,
      ),
      false,
    );
    assert.equal(
      isAttenuated(
        {
          ...baseParent,
          id: 'widen-filter-fields',
          constraints: { ...baseParent.constraints, allowed_filter_fields: ['id', 'name', 'ssn'] },
        },
        baseParent,
      ),
      false,
    );
    assert.equal(
      isAttenuated(
        {
          ...baseParent,
          id: 'case-insensitive-narrow',
          constraints: {
            ...baseParent.constraints,
            allowed_fields: ['id', 'name'],
            allowed_filter_fields: ['ID'],
            denied_fields: ['PASSWORD_HASH', 'secret_note'],
            mask_fields: ['SSN', 'email'],
          },
        },
        baseParent,
      ),
      true,
    );
  });
});

describe('MCP embedded resource & mask-only enforcement', () => {
  it('filters JSON inside content[].resource.text and blocks plain text, blob, and non-text media', async () => {
    const policy: PolicyFile = {
      policy_version: 'mcp-res-v1',
      default_deny: true,
      on_error: 'deny',
      rules: [
        {
          id: 'search',
          permit: true,
          principal: 'support-agent',
          operation: 'customer.search',
          transform: { max_rows: 10, allowed_fields: ['id', 'name'], mask_fields: ['name'] },
          effects: 'READ',
        },
      ],
    };

    const boundary = createBoundary({ policy });
    const strictGuard = createMcpToolGuard(boundary, () => ({ principal: 'support-agent', tenant: 'acme' }));

    const filteredRes = await strictGuard(
      { params: { name: 'customer.search', arguments: {} } },
      async () => ({
        content: [
          {
            type: 'resource',
            resource: {
              uri: 'customer://1',
              mimeType: 'application/json',
              text: JSON.stringify({ id: 1, name: 'Ada', ssn: '123-45-6789' }),
            },
          },
        ],
      }),
    );
    const resObj = filteredRes.content[0].resource as { uri: string; text: string };
    assert.equal(resObj.uri, 'customer://1');
    assert.deepEqual(JSON.parse(resObj.text), { id: 1, name: '[REDACTED]' });

    await assert.rejects(
      () =>
        strictGuard({ params: { name: 'customer.search', arguments: {} } }, async () => ({
          content: [
            {
              type: 'resource',
              resource: { uri: 'customer://1', mimeType: 'text/plain', text: 'SSN=123-45-6789' },
            },
          ],
        })),
      (e: unknown) => e instanceof BoundaryError && e.code === 'DataPolicyError',
    );

    await assert.rejects(
      () =>
        strictGuard({ params: { name: 'customer.search', arguments: {} } }, async () => ({
          content: [
            {
              type: 'resource',
              resource: { uri: 'customer://1', mimeType: 'application/octet-stream', blob: 'AQID' },
            },
          ],
        })),
      (e: unknown) => e instanceof BoundaryError && e.code === 'DataPolicyError',
    );

    await assert.rejects(
      () =>
        strictGuard({ params: { name: 'customer.search', arguments: {} } }, async () => ({
          content: [{ type: 'image', data: 'base64...', mimeType: 'image/png' }],
        })),
      (e: unknown) => e instanceof BoundaryError && e.code === 'DataPolicyError',
    );

    const optInGuard = createMcpToolGuard(boundary, () => ({ principal: 'support-agent', tenant: 'acme' }), {
      nonJsonTextPolicy: 'allow',
    });
    const optInRes = await optInGuard({ params: { name: 'customer.search', arguments: {} } }, async () => ({
      content: [
        { type: 'resource', resource: { uri: 'customer://1', blob: 'AQID' } },
        { type: 'image', data: 'base64...', mimeType: 'image/png' },
      ],
    }));
    assert.equal(optInRes.content.length, 2);
  });

  it('supports mask-only mode without allowed_fields while preserving unmasked keys and skipping proto keys', async () => {
    const policy: PolicyFile = {
      policy_version: 'mcp-mask-only-v1',
      default_deny: true,
      on_error: 'deny',
      rules: [
        {
          id: 'lookup',
          permit: true,
          principal: 'support-agent',
          operation: 'customer.lookup',
          transform: { mask_fields: ['ssn', 'profile.secret', 'tokens[].value'] },
          effects: 'READ',
        },
      ],
    };

    const boundary = createBoundary({ policy });
    const guard = createMcpToolGuard(boundary, () => ({ principal: 'support-agent', tenant: 'acme' }));

    const maliciousJson =
      '{"id":1,"extra":"keep","ssn":"123-45-6789","profile":{"name":"Ada","secret":"top"},"tokens":[{"kind":"api","value":"tok_1"}],"__proto__":{"polluted":true},"constructor":{"bad":1}}';

    const out = await guard({ params: { name: 'customer.lookup', arguments: {} } }, async () => ({
      content: [
        { type: 'text', text: maliciousJson },
        { type: 'resource', resource: { uri: 'customer://1', text: JSON.stringify([{ id: 2, ssn: '999', note: 'ok' }]) } },
      ],
      structuredContent: { id: 1, ssn: '123-45-6789', keepMe: true },
    }));

    const parsedText = JSON.parse(out.content[0].text!);
    assert.deepEqual(parsedText, {
      id: 1,
      extra: 'keep',
      ssn: '[REDACTED]',
      profile: { name: 'Ada', secret: '[REDACTED]' },
      tokens: [{ kind: 'api', value: '[REDACTED]' }],
    });
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
    assert.equal(Object.prototype.hasOwnProperty.call(parsedText, 'constructor'), false);

    const parsedRes = JSON.parse((out.content[1].resource as { text: string }).text);
    assert.deepEqual(parsedRes, [{ id: 2, ssn: '[REDACTED]', note: 'ok' }]);
    assert.deepEqual(out.structuredContent, { id: 1, ssn: '[REDACTED]', keepMe: true });

    await assert.rejects(
      () =>
        guard({ params: { name: 'customer.lookup', arguments: {} } }, async () => ({
          content: [{ type: 'text', text: 'raw ssn=123-45-6789' }],
        })),
      (e: unknown) => e instanceof BoundaryError && e.code === 'DataPolicyError',
    );
  });
});

describe('Glob ReDoS elimination (matchGlob)', () => {
  it('matches globs accurately and survives ReDoS stress patterns in under 5 ms', () => {
    assert.equal(matchGlob('*', 'anything'), true);
    assert.equal(matchGlob('billing.*', 'billing.refund'), true);
    assert.equal(matchGlob('billing.*', 'billing'), false);
    assert.equal(matchGlob('a?b*c', 'a?bxxc'), true);
    assert.equal(matchGlob('a?b*c', 'axbxxc'), false);

    const evilPattern = `${'a*'.repeat(25)}b`;
    const evilValue = `${'a'.repeat(5000)}c`;

    const t0 = performance.now();
    const matched = matchGlob(evilPattern, evilValue);
    const elapsedMs = performance.now() - t0;

    assert.equal(matched, false);
    assert.ok(elapsedMs < 5, `matchGlob ReDoS stress took ${elapsedMs.toFixed(2)}ms (expected < 5ms)`);

    const policy: PolicyFile = {
      policy_version: 'glob-redos-v1',
      default_deny: true,
      rules: [{ id: 'evil-glob', permit: true, principal: 'bot', operation: evilPattern, effects: 'READ' }],
    };
    const t1 = performance.now();
    const evalRes = evaluate(policy, {
      action_id: 'redos-1',
      principal: { type: 'agent', id: 'bot' },
      resource: 'mcp-tool',
      operation: evilValue,
    });
    const evalMs = performance.now() - t1;
    assert.equal(evalRes.decision, 'DENY');
    assert.ok(evalMs < 5, `evaluate ReDoS stress took ${evalMs.toFixed(2)}ms (expected < 5ms)`);
  });
});

describe('Core hardening regression suite (engine mask-only, sci-notation, depth, canonical, egress attenuation)', () => {
  it('applies mask-only policy in BoundaryEngine.execute without wiping unmasked fields (DEF-010)', () => {
    const kp = generateEd25519();
    const eng = new BoundaryEngine({
      policy: {
        policy_version: 'mask-eng-v1',
        rules: [{ id: 'r', permit: true, principal: 'bot', operation: 'lookup', transform: { mask_fields: ['ssn'] } }],
      },
      privateKeyPem: kp.privateKey,
      logLevel: 'silent',
    });
    const res = eng.execute(
      { action_id: 'm1', principal: { type: 'agent', id: 'bot' }, resource: 'r', operation: 'lookup' },
      [{ id: 1, name: 'Ada', ssn: '999-00-1111' }],
    );
    assert.deepEqual(res.filtered_rows, [{ id: 1, name: 'Ada', ssn: '[REDACTED]' }]);
  });

  it('blocks scientific-notation numeric string bypasses and missing classification in evaluate()', () => {
    const pol: PolicyFile = {
      policy_version: 'sci-v1',
      rules: [
        { id: 'allow', permit: true, principal: 'bot', operation: 'refund', when: { classification_lte: 'INTERNAL' } },
        { id: 'forbid-big', permit: false, principal: 'bot', operation: 'refund', when: { args: { amount: { gt: 1000 } } } },
      ],
    };
    const sci = evaluate(pol, {
      action_id: 's1',
      principal: { type: 'agent', id: 'bot' },
      resource: 'r',
      operation: 'refund',
      classification: 'INTERNAL',
      args: { amount: '1e4' },
    });
    assert.equal(sci.decision, 'DENY');

    const missingClass = evaluate(pol, {
      action_id: 's2',
      principal: { type: 'agent', id: 'bot' },
      resource: 'r',
      operation: 'refund',
      args: { amount: 10 },
    });
    assert.equal(missingClass.decision, 'DENY');

    assert.ok(validatePolicy({ policy_version: 'v', on_error: 'maybe' as never, rules: [{ id: 'r', permit: true }] }).length > 0);
    assert.ok(
      validatePolicy({
        policy_version: 'v',
        rules: [{ id: 'r', permit: true, when: { args: { amount: { bogus: 1 } as never } } }],
      }).length > 0,
    );
  });

  it('handles deeply nested arrays safely, strips opaque Maps in wildcards, and canonicalizes strictly', () => {
    let deepArr: unknown = [{ a: 1 }];
    for (let i = 0; i < 1200; i++) deepArr = [deepArr];
    const safe = filterRows([{ nested: deepArr }], ['nested', 'a']);
    assert.ok(Array.isArray(safe.filtered));

    const withMap = filterRows([{ id: 1, meta: new Map([['ssn', '999']]) }], ['id', 'meta.*']);
    assert.equal('meta' in withMap.filtered[0], false);

    assert.equal(canonicalize({ a: undefined, b: 1 }), '{"b":1}');
    assert.throws(() => canonicalize({ x: Number.NaN }), BoundaryError);
    const cyc: Record<string, unknown> = {};
    cyc.self = cyc;
    assert.throws(() => canonicalize(cyc), BoundaryError);
  });

  it('closes egress drop, case-insensitive allowed_fields, wildcard narrowing, and bogus classification in isAttenuated', () => {
    const parent: Capability = {
      capability_version: '1',
      id: 'p',
      principal: { type: 'agent', id: 'a' },
      resource: { type: 'c' },
      operation: { type: 'q' },
      constraints: { allowed_fields: ['ID', 'profile.*'] },
      data_policy: { maximum_classification: 'INTERNAL' },
      egress: { allowed_destinations: ['api.example.com'] },
      effects: { type: 'READ' },
    };
    assert.equal(isAttenuated({ ...parent, id: 'drop-egress', egress: undefined }, parent), false);
    assert.equal(
      isAttenuated({ ...parent, id: 'case-narrow', constraints: { allowed_fields: ['id', 'profile.name'] } }, parent),
      true,
    );
    assert.equal(
      isAttenuated(
        { ...parent, id: 'bogus-class', data_policy: { maximum_classification: 'BOGUS' as never } },
        { ...parent, data_policy: { maximum_classification: 'BOGUS' as never } },
      ),
      false,
    );
  });

  it('accepts silent log_level, exports toOtelAttributes, computes impact diff, and binds ApprovalToken purpose/destination', () => {
    assert.deepEqual(validateBoundaryConfig({ policy_path: 'p.json', log_level: 'silent' }), []);
    const attrs = toOtelAttributes({
      event: 'receipt',
      timestamp: new Date().toISOString(),
      request_id: 'req-1',
      component: 'engine',
      principal: 'bot',
    });
    assert.equal(attrs['boundary.event'], 'receipt');

    const diff = diffPoliciesWithImpact(
      { policy_version: '1', rules: [{ id: 'r', permit: true, operation: 'billing.refund', require_approval: true, transform: { max_rows: 5, allowed_fields: ['id'] } }] },
      { policy_version: '2', rules: [{ id: 'r', permit: true, operation: 'billing.refund', require_approval: false, transform: { max_rows: 50, allowed_fields: ['id', 'ssn'] } }] },
    );
    assert.ok(diff.impact.some((i) => i.severity === 'HIGH' && i.summary.includes('require_approval')));
    assert.ok(diff.impact.some((i) => i.severity === 'WARN' && i.summary.includes('max_rows')));

    const kp = generateEd25519();
    const pol: PolicyFile = {
      policy_version: 'ap-ctx',
      rules: [{ id: 'r', permit: true, principal: 'bot', operation: 'http.get', require_approval: true, egress: { allowed_destinations: ['a.example.com', 'b.example.com'] } }],
    };
    const tok = createApprovalToken(
      { action_id: 'a1', principal: { type: 'agent', id: 'bot', tenant: 'acme' }, purpose: 'support', destination: 'a.example.com', resource: 'http-endpoint', operation: 'http.get' },
      pol,
      { approver: 'lead@acme.com', privateKeyPem: kp.privateKey },
    );
    const b = createBoundary({ policy: pol, privateKeyPem: kp.privateKey, publicKeyPem: kp.publicKey, approvalPublicKeyPem: kp.publicKey });
    assert.throws(
      () =>
        b.engine.execute({
          action_id: 'a2',
          principal: { type: 'agent', id: 'bot', tenant: 'acme' },
          purpose: 'support',
          destination: 'b.example.com',
          resource: 'http-endpoint',
          operation: 'http.get',
          approval_token: tok,
        }),
      /destination mismatch/i,
    );
  });

  it('does not burn single-use ApprovalToken when SQL transformation fails pre-execution', () => {
    const kp = generateEd25519();
    const store = new JsonFileBoundaryStore(join(mkdtempSync(join(tmpdir(), 'aeb-ap-')), 's.json'));
    const pol: PolicyFile = {
      policy_version: 'ap-noburn',
      rules: [{ id: 'r', permit: true, principal: 'bot', operation: 'db.query', require_approval: true, transform: { max_rows: 5, allowed_fields: ['id'] } }],
    };
    const b = createBoundary({ policy: pol, privateKeyPem: kp.privateKey, publicKeyPem: kp.publicKey, approvalPublicKeyPem: kp.publicKey, store });
    const badSqlReq = {
      action_id: 's-bad',
      principal: { type: 'agent' as const, id: 'bot', tenant: 'acme' },
      resource: 'database',
      operation: 'db.query',
      sql: 'SELECT id FROM customers; DROP TABLE customers',
    };
    const tok = createApprovalToken(badSqlReq, pol, { approver: 'lead@acme.com', privateKeyPem: kp.privateKey });
    assert.throws(() => b.engine.execute({ ...badSqlReq, approval_token: tok }), /non-SELECT statement DROP denied|multiple SQL statements/i);
    assert.equal(store.hasConsumedApproval(tok.approval_id), false);
    const okReq = { ...badSqlReq, sql: 'SELECT id FROM customers' };
    assert.equal(
      b.engine.execute({ ...okReq, approval_token: createApprovalToken(okReq, pol, { approver: 'lead@acme.com', privateKeyPem: kp.privateKey }) }).state,
      'RECEIPTED',
    );
  });

  it('enforces capability maximum_classification on allowlisted destinations, re-filters cached replays under tightened policy, and flags >64KB omitted cache (DEF-001/012/013/019)', async () => {
    const kp = generateEd25519();
    const pol: PolicyFile = {
      policy_version: 'eg-cls-v1',
      rules: [
        {
          id: 'crm',
          permit: true,
          principal: 'bot',
          operation: 'customer.read',
          when: { classification_lte: 'INTERNAL' },
          transform: { max_rows: 5, allowed_fields: ['id', 'email'] },
          egress: { allowed_destinations: ['api.crm.example.com'] },
          effects: 'READ',
        },
      ],
    };
    const eng = new BoundaryEngine({ policy: pol, privateKeyPem: kp.privateKey, logLevel: 'silent' });
    assert.throws(
      () =>
        eng.execute(
          {
            action_id: 'sec-row-1',
            principal: { type: 'agent', id: 'bot', tenant: 'acme' },
            resource: 'customer',
            operation: 'customer.read',
            classification: 'INTERNAL',
            destination: 'api.crm.example.com',
          },
          [{ id: 1, email: 'a@b.com' }],
          ['SECRET'],
        ),
      /exceeds capability maximum_classification/i,
    );

    // DEF-013: tightened policy re-filters cached write output without re-running handler
    const shared = new MemoryBoundaryStore();
    const polV1: PolicyFile = {
      policy_version: 'w-v1',
      rules: [{ id: 'w', permit: true, principal: 'bot', operation: 'billing.charge', transform: { allowed_fields: ['id', 'email'] }, effects: 'PAY' }],
    };
    const polV2: PolicyFile = {
      policy_version: 'w-v2',
      rules: [{ id: 'w', permit: true, principal: 'bot', operation: 'billing.charge', transform: { allowed_fields: ['id'] }, effects: 'PAY' }],
    };
    const b1 = createBoundary({ policy: polV1, privateKeyPem: kp.privateKey, publicKeyPem: kp.publicKey, store: shared });
    const b2 = createBoundary({ policy: polV2, privateKeyPem: kp.privateKey, publicKeyPem: kp.publicKey, store: shared });
    let calls = 0;
    await b1.guardTool({ tool: 'billing.charge', principal: 'bot', idempotency_key: 'k-tight', args: { x: 1 } }, async () => {
      calls++;
      return { id: 'c1', email: 'alice@example.com' };
    });
    const replayTight = await b2.guardTool({ tool: 'billing.charge', principal: 'bot', idempotency_key: 'k-tight', args: { x: 1 } }, async () => {
      calls++;
      return { id: 'c2', email: 'bob@example.com' };
    });
    assert.equal(calls, 1);
    assert.equal(replayTight.replayed, true);
    assert.deepEqual(replayTight.data, { id: 'c1' });

    // Unconstrained -> allowed_fields policy upgrade preserves allowed fields from cached raw object
    const storeUp = new MemoryBoundaryStore();
    const bOpen = createBoundary({
      policy: { policy_version: 'open', rules: [{ id: 'w', permit: true, principal: 'bot', operation: 'billing.charge', effects: 'PAY' }] },
      privateKeyPem: kp.privateKey,
      publicKeyPem: kp.publicKey,
      store: storeUp,
    });
    const bNarrow = createBoundary({ policy: polV2, privateKeyPem: kp.privateKey, publicKeyPem: kp.publicKey, store: storeUp });
    await bOpen.guardTool({ tool: 'billing.charge', principal: 'bot', idempotency_key: 'k-up', args: { x: 1 } }, async () => ({
      id: 'c9',
      email: 'secret@example.com',
    }));
    const upReplay = await bNarrow.guardTool({ tool: 'billing.charge', principal: 'bot', idempotency_key: 'k-up', args: { x: 1 } }, async () => ({
      id: 'c10',
      email: 'never@example.com',
    }));
    assert.equal(upReplay.replayed, true);
    assert.deepEqual(upReplay.data, { id: 'c9' });

    // DEF-019: >64KB write output sets cachedOutputOmitted=true on replay without re-running handler
    let bigCalls = 0;
    const huge = 'x'.repeat(70_000);
    await b1.guardTool({ tool: 'billing.charge', principal: 'bot', idempotency_key: 'k-big', args: { big: 1 } }, async () => {
      bigCalls++;
      return { id: 'big', email: huge };
    });
    const bigReplay = await b1.guardTool({ tool: 'billing.charge', principal: 'bot', idempotency_key: 'k-big', args: { big: 1 } }, async () => {
      bigCalls++;
      return { id: 'big2', email: huge };
    });
    assert.equal(bigCalls, 1);
    assert.equal(bigReplay.replayed, true);
    assert.equal(bigReplay.cachedOutputOmitted, true);
  });

  it('commits Fetch Response status/headers/body to GET receipt output_hash and re-checks policy on 303 POST->GET redirect (DEF-025/026)', async () => {
    const pol: PolicyFile = {
      policy_version: 'http-h-v1',
      rules: [
        { id: 'get-ok', permit: true, principal: 'bot', operation: 'http.get', egress: { allowed_destinations: ['api.crm.example.com'] }, effects: 'READ' },
        { id: 'post-ok', permit: true, principal: 'bot', operation: 'http.post', egress: { allowed_destinations: ['api.crm.example.com'] }, effects: 'SEND' },
      ],
    };
    const b = createBoundary({ policy: pol });
    const r1 = await b.guardFetch({ method: 'GET', url: 'https://api.crm.example.com/a', principal: 'bot' }, async () => new Response('body-one', { status: 200 }));
    const r2 = await b.guardFetch({ method: 'GET', url: 'https://api.crm.example.com/a', principal: 'bot' }, async () => new Response('body-two', { status: 200 }));
    assert.notEqual(r1.receipt.output_hash, r2.receipt.output_hash);
    assert.equal(await r1.response.text(), 'body-one');
    assert.equal(await r2.response.text(), 'body-two');

    // Redirect method change POST -> GET denied when http.get is not permitted
    const postOnly = createBoundary({
      policy: {
        policy_version: 'post-only',
        rules: [{ id: 'p', permit: true, principal: 'bot', operation: 'http.post', egress: { allowed_destinations: ['api.crm.example.com'] }, effects: 'SEND' }],
      },
    });
    await assert.rejects(
      () =>
        postOnly.guardFetch(
          { method: 'POST', url: 'https://api.crm.example.com/submit', body: { a: 1 }, principal: 'bot', followRedirects: true },
          async () => new Response(null, { status: 303, headers: { location: 'https://api.crm.example.com/result' } }),
        ),
      /redirect method change/i,
    );
  });

  it('redacts sensitive subtrees, validates identity/narrowSelect bounds, and verifies anchored receipt segments safely (DEF-022/035/036/038)', () => {
    const redacted = redactObject({ ok: 1, secret: { nested: 'raw', arr: [1, 2] }, items: [{ password: 'pw', safe: 'hi' }] });
    assert.equal(redacted.secret, '[REDACTED]');
    assert.deepEqual(redacted.items, [{ password: '[REDACTED]', safe: 'hi' }]);

    assert.throws(() => resolveIdentity({ type: 'superadmin' as never, id: 'bot' }), /principal\.type/);
    assert.throws(() => resolveIdentity({ type: 'agent', id: 'bot', delegated_from: ['bad\x00parent'] }), /control/);
    assert.throws(() => narrowSelect('SELECT id FROM t', { allowed_fields: ['id'], max_rows: 0 }), /positive integer/);
    assert.throws(() => narrowSelect('SELECT id FROM t', { allowed_fields: ['id'], max_rows: 5, tenant_field: 'org_id' }), /must both be provided/);

    // Defensive verifyReceipt & anchored chain segment with key resolver
    assert.equal(verifyReceipt(null as never, 'bad-key'), false);
    const kp1 = generateEd25519('k1');
    const kp2 = generateEd25519('k2');
    const pol: PolicyFile = { policy_version: 'seg', rules: [{ id: 'a', permit: true, principal: 'bot', operation: 'op' }] };
    const store = new MemoryBoundaryStore();
    const b1 = createBoundary({ policy: pol, privateKeyPem: kp1.privateKey, publicKeyPem: kp1.publicKey, kid: 'k1', store });
    const b2 = createBoundary({ policy: pol, privateKeyPem: kp2.privateKey, publicKeyPem: kp2.publicKey, kid: 'k2', store });
    const r0 = b1.engine.execute({ action_id: '0', principal: { type: 'agent', id: 'bot' }, resource: 'r', operation: 'op' }).receipt!;
    const r1 = b2.engine.execute({ action_id: '1', principal: { type: 'agent', id: 'bot' }, resource: 'r', operation: 'op' }).receipt!;
    const seg = verifyReceiptChain([r1], kp2.publicKey, {
      startSequence: 1,
      anchorPrevHash: hashValue(r0),
      resolvePublicKey: (kid) => (kid === 'k1' ? kp1.publicKey : kp2.publicKey),
    });
    assert.equal(seg.valid, true);
  });
});
