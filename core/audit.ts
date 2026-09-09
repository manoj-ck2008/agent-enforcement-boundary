// Stable audit-event schema (§55). Machine-readable, redacted by construction.
import type { AuditEvent, AuditEventType } from './types.js';

const REDACT_KEYS = new Set(['password', 'passwd', 'secret', 'token', 'api_key', 'apikey', 'authorization', 'cookie', 'set-cookie', 'private_key', 'ssn', 'salary', 'private_notes']);

export function redactValue(key: string, value: unknown): unknown {
  if (REDACT_KEYS.has(key.toLowerCase())) return '[REDACTED]';
  if (typeof value === 'string' && value.length > 4096) return value.slice(0, 4096) + '…[TRUNCATED]';
  return value;
}

export function redactObject(o: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(o)) {
    if (v !== null && typeof v === 'object' && !Array.isArray(v)) {
      out[k] = redactObject(v as Record<string, unknown>);
    } else if (Array.isArray(v)) {
      out[k] = v.map((e) => (e !== null && typeof e === 'object' ? redactObject(e as Record<string, unknown>) : redactValue(k, e)));
    } else {
      out[k] = redactValue(k, v);
    }
  }
  return out;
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
