import { randomUUID } from 'node:crypto';
import { BoundaryEngine } from '../core/engine.js';
import type { AgentRequest } from '../core/types.js';
import { Errors } from '../core/errors.js';
import { redactObject } from '../core/audit.js';

const BLOCKED_HOSTS = ['169.254.169.254', 'metadata.google.internal', 'metadata.google'];
const PRIVATE_RE = /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;
const MAX_BODY_BYTES = 64 * 1024;
const ALLOWED_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);

/** HTTP adapter: destination identity, method/body constraints, SSRF guard, receipt. */
export interface HttpOutbound { method: string; url: string; headers?: Record<string, string>; body?: unknown; principal: string; tenant?: string; purpose?: string }

export function checkSsrf(url: string, allowPrivate = false): void {
  let u: URL;
  try { u = new URL(url); } catch { throw Errors.policy(`invalid URL: ${url.slice(0, 128)}`); }
  if (!['https:', 'http:'].includes(u.protocol)) throw Errors.policy(`URL scheme denied: ${u.protocol}`);
  if (BLOCKED_HOSTS.includes(u.hostname)) throw Errors.policy(`SSRF denied: metadata host ${u.hostname}`);
  if (!allowPrivate && PRIVATE_RE.test(u.hostname)) throw Errors.policy(`SSRF denied: private host ${u.hostname} (allowlist required)`);
  if (u.username || u.password) throw Errors.policy('SSRF denied: credentials in URL (use credential broker)');
}

function checkBody(body: unknown): void {
  if (body === undefined || body === null) return;
  const bytes = Buffer.byteLength(JSON.stringify(body), 'utf8');
  if (bytes > MAX_BODY_BYTES) throw Errors.policy(`HTTP body exceeds 64KB bound (${bytes} bytes)`);
}

function sanitizeHeaders(headers: Record<string, string> = {}): Record<string, string> {
  const redacted = redactObject(headers) as Record<string, string>;
  for (const k of Object.keys(redacted)) {
    if (/^x-mcp-/i.test(k)) throw Errors.policy(`HTTP header denied (tool-injected): ${k}`);
  }
  return redacted;
}

export function httpToRequest(h: HttpOutbound): AgentRequest {
  checkSsrf(h.url);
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
