// Stable audit-event schema (§55). Machine-readable, redacted by construction.
import type { AuditEvent, AuditEventType } from './types.js';

export const REDACT_KEYS = new Set([
  'password',
  'passwd',
  'secret',
  'token',
  'api_key',
  'apikey',
  'x-api-key',
  'x-auth-token',
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'private_key',
  'access_token',
  'refresh_token',
  'credit_card',
  'card_number',
  'ssn',
  'salary',
  'private_notes',
]);

export function redactValue(key: string, value: unknown): unknown {
  if (REDACT_KEYS.has(key.toLowerCase())) return '[REDACTED]';
  if (typeof value === 'string' && value.length > 4096) return value.slice(0, 4096) + '…[TRUNCATED]';
  return value;
}

function redactArray(arr: unknown[], depth: number): unknown[] {
  if (depth >= 16) return ['[TRUNCATED]'];
  return arr.map((e) => {
    if (Array.isArray(e)) return redactArray(e, depth + 1);
    if (e !== null && typeof e === 'object') return redactObjectInner(e as Record<string, unknown>, depth + 1);
    return typeof e === 'string' && e.length > 4096 ? e.slice(0, 4096) + '…[TRUNCATED]' : e;
  });
}

function redactObjectInner(o: Record<string, unknown>, depth: number): Record<string, unknown> {
  if (depth >= 16) return { _truncated: true };
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(o)) {
    // Check sensitive key FIRST so entire sensitive subtrees (objects or arrays) are redacted as a unit.
    if (REDACT_KEYS.has(k.toLowerCase())) {
      out[k] = '[REDACTED]';
      continue;
    }
    if (Array.isArray(v)) {
      out[k] = redactArray(v, depth + 1);
    } else if (v !== null && typeof v === 'object') {
      out[k] = redactObjectInner(v as Record<string, unknown>, depth + 1);
    } else {
      out[k] = redactValue(k, v);
    }
  }
  return out;
}

export function redactObject(o: Record<string, unknown>): Record<string, unknown> {
  return redactObjectInner(o, 0);
}

export function makeAuditEvent(
  event: AuditEventType,
  fields: Omit<AuditEvent, 'event' | 'timestamp'> & { timestamp?: string },
): AuditEvent {
  const detail = fields.detail ? redactObject(fields.detail) : undefined;
  return {
    event,
    timestamp: fields.timestamp ?? new Date().toISOString(),
    request_id: fields.request_id,
    trace_id: fields.trace_id,
    component: fields.component,
    principal: fields.principal,
    capability: fields.capability,
    resource: fields.resource,
    operation: fields.operation,
    policy_version: fields.policy_version,
    decision: fields.decision,
    state: fields.state,
    ...(detail ? { detail } : {}),
  };
}

/** OTel span attribute mapping (no mandatory telemetry; use where OTel is present). */
export function toOtelAttributes(e: AuditEvent): Record<string, string> {
  const attrs: Record<string, string> = {
    'boundary.event': e.event,
    'boundary.request_id': e.request_id,
    'boundary.component': e.component,
  };
  if (e.trace_id) attrs['trace.id'] = e.trace_id;
  if (e.principal) attrs['enduser.id'] = e.principal;
  if (e.capability) attrs['boundary.capability'] = e.capability;
  if (e.resource) attrs['boundary.resource'] = e.resource ?? '';
  if (e.operation) attrs['boundary.operation'] = e.operation ?? '';
  if (e.policy_version) attrs['boundary.policy_version'] = e.policy_version ?? '';
  if (e.decision) attrs['boundary.decision'] = e.decision ?? '';
  if (e.state) attrs['boundary.state'] = e.state ?? '';
  return attrs;
}
