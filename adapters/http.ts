import { BoundaryEngine } from '../core/engine.js';
import type { AgentRequest } from '../core/types.js';
import { Errors } from '../core/errors.js';

const BLOCKED_HOSTS = ['169.254.169.254', 'metadata.google.internal', 'metadata.google'];
const PRIVATE_RE = /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;

/** HTTP adapter: destination identity, method/body constraints, SSRF guard, receipt. */
export interface HttpOutbound { method: string; url: string; headers?: Record<string, string>; body?: unknown; principal: string; tenant?: string; purpose?: string }

export function checkSsrf(url: string, allowPrivate = false): void {
  let u: URL;
  try { u = new URL(url); } catch { throw Errors.policy(`invalid URL: ${url}`); }
  if (!['https:', 'http:'].includes(u.protocol)) throw Errors.policy(`URL scheme denied: ${u.protocol}`);
  if (BLOCKED_HOSTS.includes(u.hostname)) throw Errors.policy(`SSRF denied: metadata host ${u.hostname}`);
  if (!allowPrivate && PRIVATE_RE.test(u.hostname)) throw Errors.policy(`SSRF denied: private host ${u.hostname} (allowlist required)`);
}

export function httpToRequest(h: HttpOutbound): AgentRequest {
  checkSsrf(h.url);
  if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(h.method.toUpperCase())) {
    throw Errors.policy(`HTTP method denied: ${h.method}`);
  }
  return {
    action_id: `http-${Date.now()}`,
    principal: { type: 'agent', id: h.principal, tenant: h.tenant ?? 'default' },
    purpose: h.purpose,
    resource: 'http-endpoint',
    operation: `http.${h.method.toLowerCase()}`,
    args: { url: h.url, headers: h.headers ?? {}, body: h.body ?? null },
    destination: new URL(h.url).hostname,
    classification: 'INTERNAL',
  };
}

export function enforceHttp(engine: BoundaryEngine, h: HttpOutbound) {
  return engine.execute(httpToRequest(h), []);
}
