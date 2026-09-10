import { randomUUID } from 'node:crypto';
import { BoundaryEngine } from '../core/engine.js';
import type { AgentRequest } from '../core/types.js';
import { Errors } from '../core/errors.js';

const BLOCKED_HOSTS = ['169.254.169.254', 'metadata.google.internal', 'metadata.google'];
const PRIVATE_RE = /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;
const MAX_BODY_BYTES = 64 * 1024;
const ALLOWED_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);

/** Literal loopback/link-local forms the hostname-string check cannot see. */
function isLoopbackLiteral(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h.endsWith('.localhost')) return true;
  if (h === '0.0.0.0' || h === '::' || h === '::1') return true;
  // IPv4 decimal integer (2130706433), octal (0177.0.0.1), hex (0x7f.0.0.1)
  if (/^(\d+|0x[0-9a-f]+|0[0-7]+)(\.(\d+|0x[0-9a-f]+|0[0-7]+)){0,3}$/i.test(h)) {
    const parts = h.split('.');
    const vals = parts.map((p) => (/^0x/i.test(p) ? parseInt(p, 16) : /^0[0-7]+$/.test(p) && p.length > 1 ? parseInt(p, 8) : parseInt(p, 10)));
    if (vals.some((v) => Number.isNaN(v))) return false;
    let n: number;
    if (vals.length === 1) n = vals[0];
    else {
      n = 0;
      for (const v of vals) n = n * 256 + v;
    }
    if ((n >>> 24) === 127 || n === 0) return true; // 127/8 or 0.0.0.0
  }
  return false;
}

/** HTTP adapter: destination identity, method/body constraints, SSRF guard, receipt. */
export interface HttpOutbound { method: string; url: string; headers?: Record<string, string>; body?: unknown; principal: string; tenant?: string; purpose?: string; allowPrivate?: boolean }

export function checkSsrf(url: string, allowPrivate = false): void {
  let u: URL;
  try { u = new URL(url); } catch { throw Errors.policy(`invalid URL: ${url.slice(0, 128)}`); }
  if (!['https:', 'http:'].includes(u.protocol)) throw Errors.policy(`URL scheme denied: ${u.protocol}`);
  if (BLOCKED_HOSTS.includes(u.hostname)) throw Errors.policy(`SSRF denied: metadata host ${u.hostname}`);
  // F03: hostname-string checks miss literal loopback forms — block them explicitly.
  // Residual (documented): DNS-rebinding and redirects need fetch-layer enforcement (P1).
  if (!allowPrivate && (PRIVATE_RE.test(u.hostname) || isLoopbackLiteral(u.hostname))) {
    throw Errors.policy(`SSRF denied: loopback/private host ${u.hostname} (allowlist required)`);
  }
  if (u.username || u.password) throw Errors.policy('SSRF denied: credentials in URL (use credential broker)');
}

function checkBody(body: unknown): void {
  if (body === undefined || body === null) return;
  const bytes = Buffer.byteLength(JSON.stringify(body), 'utf8');
  if (bytes > MAX_BODY_BYTES) throw Errors.policy(`HTTP body exceeds 64KB bound (${bytes} bytes)`);
}

function sanitizeHeaders(headers: Record<string, string> = {}): Record<string, string> {
  // F26: credentials are DENIED, never redacted-and-forwarded into enforcement args.
  for (const k of Object.keys(headers)) {
    if (/^(authorization|cookie|set-cookie|x-api-key|api-key)$/i.test(k)) {
      throw Errors.policy(`HTTP header denied (credential must use broker, never the boundary): ${k}`);
    }
    if (/^x-mcp-/i.test(k)) throw Errors.policy(`HTTP header denied (tool-injected): ${k}`);
  }
  return { ...headers };
}

export function httpToRequest(h: HttpOutbound): AgentRequest {
  checkSsrf(h.url, h.allowPrivate ?? false);
  const method = h.method.toUpperCase();
  if (!ALLOWED_METHODS.has(method)) {
    throw Errors.policy(`HTTP method denied: ${h.method}`);
  }
  checkBody(h.body);
  const headers = sanitizeHeaders(h.headers);
  return {
    action_id: `http-${randomUUID()}`,
    principal: { type: 'agent', id: h.principal, tenant: h.tenant ?? 'default' },
    purpose: h.purpose,
    resource: 'http-endpoint',
    operation: `http.${method.toLowerCase()}`,
    args: { url: h.url, headers, body: h.body ?? null },
    destination: new URL(h.url).hostname,
    classification: 'INTERNAL',
  };
}

export function enforceHttp(engine: BoundaryEngine, h: HttpOutbound) {
  return engine.execute(httpToRequest(h), []);
}
