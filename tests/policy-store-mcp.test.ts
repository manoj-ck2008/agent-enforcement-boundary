import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  BoundaryError,
  JsonFileBoundaryStore,
  createApprovalToken,
  createBoundary,
  createMcpToolGuard,
  evaluate,
  generateEd25519,
  isAttenuated,
  verifyReceiptChain,
  type Capability,
  type PolicyFile,
} from '../index.js';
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
