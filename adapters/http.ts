import { randomUUID } from 'node:crypto';
import { BoundaryEngine } from '../core/engine.js';
import type { AgentRequest } from '../core/types.js';
import type { ApprovalToken } from '../core/approval.js';
import { Errors } from '../core/errors.js';
import { checkSsrfUrl, resolveAndCheckSsrfUrl, type DnsLookupFn } from '../core/net.js';

export type { DnsLookupFn };

const MAX_BODY_BYTES = 64 * 1024;
const ALLOWED_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);

/** HTTP adapter: destination identity, method/body constraints, CIDR + DNS SSRF guard, redirect policy. */
export interface HttpOutbound {
  method: string;
  url: string;
  headers?: Record<string, string>;
  body?: unknown;
  principal: string;
  tenant?: string;
  purpose?: string;
  allowPrivate?: boolean;
  followRedirects?: boolean;
  maxRedirects?: number;
  resolveDns?: boolean;
  lookupFn?: DnsLookupFn;
  idempotency_key?: string;
  approval_token?: ApprovalToken;
}

export function checkSsrf(url: string, allowPrivate = false): void {
  checkSsrfUrl(url, allowPrivate);
}

export async function resolveAndCheckSsrf(
  url: string,
  opts?: { allowPrivate?: boolean; lookupFn?: DnsLookupFn },
): Promise<void> {
  await resolveAndCheckSsrfUrl(url, opts);
}

function checkBody(body: unknown): void {
  if (body === undefined || body === null) return;
  let serialized: string;
  try {
    serialized = typeof body === 'string' ? body : JSON.stringify(body);
  } catch (e) {
    throw Errors.policy(`HTTP body cannot be serialized: ${(e as Error).message}`);
  }
  const bytes = Buffer.byteLength(serialized, 'utf8');
  if (bytes > MAX_BODY_BYTES) throw Errors.policy(`HTTP body exceeds 64KB bound (${bytes} bytes)`);
}

function sanitizeHeaders(headers: Record<string, string> = {}): Record<string, string> {
  // Credentials are DENIED, never redacted-and-forwarded into enforcement args.
  for (const k of Object.keys(headers)) {
    if (/^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token)$/i.test(k)) {
      throw Errors.policy(`HTTP header denied (credential must use broker, never the boundary): ${k}`);
    }
    if (/^x-mcp-/i.test(k)) throw Errors.policy(`HTTP header denied (tool-injected): ${k}`);
  }
  return { ...headers };
}

export function httpToRequest(h: HttpOutbound): AgentRequest {
  const u = checkSsrfUrl(h.url, h.allowPrivate ?? false);
  const method = h.method.toUpperCase();
  if (!ALLOWED_METHODS.has(method)) {
    throw Errors.policy(`HTTP method denied: ${h.method}`);
  }
  checkBody(h.body);
  const headers = sanitizeHeaders(h.headers);
  const normalizedHost = u.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  return {
    action_id: `http-${randomUUID()}`,
    principal: { type: 'agent', id: h.principal, tenant: h.tenant ?? 'default' },
    purpose: h.purpose,
    resource: 'http-endpoint',
    operation: `http.${method.toLowerCase()}`,
    args: { url: h.url, headers, body: h.body ?? null },
    destination: normalizedHost,
    classification: 'INTERNAL',
    ...(h.idempotency_key ? { idempotency_key: h.idempotency_key } : {}),
    ...(h.approval_token ? { approval_token: h.approval_token } : {}),
  };
}

export function enforceHttp(engine: BoundaryEngine, h: HttpOutbound) {
  return engine.execute(httpToRequest(h), []);
}
