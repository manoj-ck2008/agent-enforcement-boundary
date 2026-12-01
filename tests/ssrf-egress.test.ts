import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { checkSsrf, resolveAndCheckSsrf } from '../adapters/http.js';
import { BoundaryError, createBoundary, type PolicyFile } from '../index.js';

describe('hardened IPv4/IPv6 CIDR, DNS rebinding, redirects & HTTP egress (Slice 3)', () => {
  it('blocks IPv4-mapped IPv6, link-local, ULA, NAT64, ECS metadata, CGNAT, and internal hostnames', () => {
    const evilUrls = [
      'http://[::ffff:127.0.0.1]/admin',
      'http://[::ffff:169.254.169.254]/latest/meta-data/',
      'http://[::ffff:10.0.0.1]/internal',
      'http://[fe80::1]/',
      'http://[fe80::1%25eth0]/',
      'http://[fd00::1]/admin',
      'http://[fc00::1]/admin',
      'http://[64:ff9b::127.0.0.1]/admin',
      'http://169.254.170.2/v2/credentials',
      'http://100.100.100.200/latest/meta-data/',
      'http://198.18.0.1/bench',
      'http://224.0.0.1/multicast',
      'http://metadata.goog/computeMetadata/v1/',
      'http://db.internal/secrets',
      'http://printer.local/config',
    ];

    for (const u of evilUrls) {
      assert.throws(
        () => checkSsrf(u),
        (err: unknown) => err instanceof BoundaryError && err.code === 'PolicyError',
        `Expected SSRF denial for ${u}`,
      );
    }
  });

  it('allows private RFC1918 only when allowPrivate=true while still blocking cloud metadata', () => {
    checkSsrf('http://10.0.0.5/api', true);
    assert.throws(
      () => checkSsrf('http://169.254.169.254/latest/meta-data/', true),
      (err: unknown) => err instanceof BoundaryError && err.code === 'PolicyError',
    );
    assert.throws(
      () => checkSsrf('http://169.254.170.2/v2/credentials', true),
      (err: unknown) => err instanceof BoundaryError && err.code === 'PolicyError',
    );
  });

  it('blocks DNS rebinding when hostname resolves to loopback, private, or mapped IPv6 addresses', async () => {
    await assert.rejects(
      () =>
        resolveAndCheckSsrf('https://rebind.example/data', {
          lookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
        }),
      (err: unknown) => err instanceof BoundaryError && err.code === 'PolicyError',
    );

    await assert.rejects(
      () =>
        resolveAndCheckSsrf('https://rebind-v6.example/data', {
          lookupFn: async () => [{ address: '::ffff:169.254.169.254', family: 6 }],
        }),
      (err: unknown) => err instanceof BoundaryError && err.code === 'PolicyError',
    );

    await resolveAndCheckSsrf('https://api.example.com/v1', {
      lookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
    });
  });

  it('enforces redirect: manual and blocks 302 redirects to metadata IPs or unlisted destinations', async () => {
    const policy: PolicyFile = {
      policy_version: 'http-ssrf-v1',
      default_deny: true,
      on_error: 'deny',
      rules: [
        {
          id: 'crm-fetch',
          permit: true,
          principal: 'support-agent',
          operation: 'http.get',
          egress: { allowed_destinations: ['api.crm.example.com', 'cdn.crm.example.com'] },
          effects: 'READ',
        },
      ],
    };

    const boundary = createBoundary({ policy });

    // 1. Default mode passes redirect: 'manual'
    let seenRedirect: string | undefined;
    await boundary.guardFetch(
      { method: 'GET', url: 'https://api.crm.example.com/status', principal: 'support-agent' },
      async (_url, init) => {
        seenRedirect = init.redirect;
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
    );
    assert.equal(seenRedirect, 'manual');

    // 2. followRedirects: true blocks 302 to AWS IMDS before second fetch
    let hopCalls = 0;
    await assert.rejects(
      () =>
        boundary.guardFetch(
          {
            method: 'GET',
            url: 'https://api.crm.example.com/redirect-imds',
            principal: 'support-agent',
            followRedirects: true,
          },
          async () => {
            hopCalls++;
            return new Response(null, {
              status: 302,
              headers: { location: 'http://169.254.169.254/latest/meta-data/' },
            });
          },
        ),
      (err: unknown) => err instanceof BoundaryError && err.code === 'PolicyError',
    );
    assert.equal(hopCalls, 1);

    // 3. followRedirects: true blocks 302 to unlisted external destination before second fetch
    let exfilHopCalls = 0;
    await assert.rejects(
      () =>
        boundary.guardFetch(
          {
            method: 'GET',
            url: 'https://api.crm.example.com/redirect-evil',
            principal: 'support-agent',
            followRedirects: true,
          },
          async () => {
            exfilHopCalls++;
            return new Response(null, {
              status: 302,
              headers: { location: 'https://evil.attacker.example/steal' },
            });
          },
        ),
      (err: unknown) => err instanceof BoundaryError && err.code === 'DataPolicyError',
    );
    assert.equal(exfilHopCalls, 1);

    // 4. followRedirects: true succeeds when hop target is also in allowed_destinations
    let okHops = 0;
    const okRes = await boundary.guardFetch(
      {
        method: 'GET',
        url: 'https://api.crm.example.com/redirect-cdn',
        principal: 'support-agent',
        followRedirects: true,
      },
      async (url) => {
        okHops++;
        if (url.startsWith('https://api.crm.example.com')) {
          return new Response(null, {
            status: 302,
            headers: { location: 'https://cdn.crm.example.com/asset.json' },
          });
        }
        return new Response('{"asset":true}', { status: 200 });
      },
    );
    assert.equal(okHops, 2);
    assert.equal(okRes.response.status, 200);
  });

  it('denies outbound http.* requests by default when rule omits egress.allowed_destinations', async () => {
    const policyWithoutEgress: PolicyFile = {
      policy_version: 'http-no-egress-v1',
      default_deny: true,
      on_error: 'deny',
      rules: [
        {
          id: 'open-http-bug',
          permit: true,
          principal: 'support-agent',
          operation: 'http.get',
          effects: 'READ',
        },
      ],
    };

    const strictBoundary = createBoundary({ policy: policyWithoutEgress });
    let fetchCalls = 0;
    await assert.rejects(
      () =>
        strictBoundary.guardFetch(
          { method: 'GET', url: 'https://arbitrary.external.example/leak', principal: 'support-agent' },
          async () => {
            fetchCalls++;
            return new Response('ok', { status: 200 });
          },
        ),
      (err: unknown) => err instanceof BoundaryError && err.code === 'DataPolicyError',
    );
    assert.equal(fetchCalls, 0);

    const optInBoundary = createBoundary({ policy: policyWithoutEgress, allowUnlistedHttpEgress: true });
    const res = await optInBoundary.guardFetch(
      { method: 'GET', url: 'https://arbitrary.external.example/ok', principal: 'support-agent' },
      async () => new Response('ok', { status: 200 }),
    );
    assert.equal(res.response.status, 200);
  });
});
