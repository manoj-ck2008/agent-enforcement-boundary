import { randomUUID } from 'node:crypto';
import { BoundaryEngine } from '../core/engine.js';
import type { AgentRequest, Receipt } from '../core/types.js';
import type { ApprovalToken } from '../core/approval.js';
import { BoundaryError, Errors } from '../core/errors.js';
import { filterRows } from '../core/transform.js';
import { sha256Hex, canonicalize } from '../core/capability.js';
import { validateTenant } from '../core/identity.js';
import type { Boundary } from '../sdk/typescript/src/guard.js';

/** MCP adapter: tool interception with identity propagation, payload filtering, and receipt metadata. */
export interface McpToolCall {
  tool: string;
  args?: Record<string, unknown>;
  principal: string;
  tenant?: string;
  purpose?: string;
  idempotency_key?: string;
  deduplicateByArgs?: boolean;
  approval_token?: ApprovalToken;
}

export interface McpCallToolRequest {
  params: {
    name: string;
    arguments?: Record<string, unknown>;
    _meta?: Record<string, unknown>;
  };
}

export interface McpContentItem {
  type: string;
  text?: string;
  [k: string]: unknown;
}

export interface McpCallToolResult {
  content: McpContentItem[];
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
  _meta?: Record<string, unknown>;
}

export interface McpGuardContext {
  principal: string;
  tenant?: string;
  purpose?: string;
  idempotency_key?: string;
  approval_token?: ApprovalToken;
}

export interface McpGuardOpts {
  returnErrorResultOnDeny?: boolean;
  attachReceiptMeta?: boolean;
  /** Policy for non-JSON plain text in content[].text when allowed_fields is enforced (default 'deny'). */
  nonJsonTextPolicy?: 'deny' | 'allow';
}

const TOOL_RE = /^[A-Za-z0-9_.-]{1,128}$/;
const PURPOSE_RE = /^[A-Za-z0-9_.:-]{1,128}$/;
const MAX_ARGS_BYTES = 64 * 1024;

export function validateMcpCall(call: McpToolCall): void {
  if (!TOOL_RE.test(call.tool)) throw Errors.policy(`MCP tool denied: unsafe name ${call.tool.slice(0, 64)}`);
  if (!call.principal || call.principal.length > 256) throw Errors.policy('MCP principal invalid');
  if (call.tenant !== undefined) validateTenant(call.tenant);
  if (call.purpose !== undefined && !PURPOSE_RE.test(call.purpose)) {
    throw Errors.policy(`MCP purpose denied: unsafe value ${call.purpose.slice(0, 64)}`);
  }
  const bytes = Buffer.byteLength(JSON.stringify(call.args ?? {}), 'utf8');
  if (bytes > MAX_ARGS_BYTES) throw Errors.policy(`MCP args exceed 64KB bound (${bytes} bytes)`);
}

export function mcpToRequest(call: McpToolCall, autoIdempotency = true): AgentRequest {
  validateMcpCall(call);
  const derivedKey = autoIdempotency
    ? `mcp:${call.tool}:${sha256Hex(canonicalize(call.args ?? {}))}:${call.principal}`
    : undefined;
  return {
    action_id: `mcp-${randomUUID()}`,
    principal: { type: 'agent', id: call.principal, tenant: call.tenant ?? 'default' },
    purpose: call.purpose,
    resource: 'mcp-tool',
    operation: call.tool,
    args: call.args,
    classification: 'INTERNAL',
    ...(call.idempotency_key ?? derivedKey ? { idempotency_key: call.idempotency_key ?? derivedKey } : {}),
    ...(call.approval_token ? { approval_token: call.approval_token } : {}),
  };
}

/** Filter untrusted tool output through capability allowlist before it reaches model context. */
export function filterMcpOutput(rows: Record<string, unknown>[], allowedFields: string[]): Record<string, unknown>[] {
  return filterRows(rows, allowedFields).filtered;
}

export function enforceMcp(engine: BoundaryEngine, call: McpToolCall) {
  return engine.execute(mcpToRequest(call), []);
}

const MAX_MASK_DEPTH = 32;
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function compileMaskRules(maskFields: string[]): { maskExact: Set<string>; maskBare: Set<string> } {
  const maskExact = new Set<string>();
  const maskBare = new Set<string>();
  for (const m of maskFields) {
    const clean = m.replace(/\[\]/g, '');
    if (clean.includes('.')) maskExact.add(clean);
    else maskBare.add(clean);
  }
  return { maskExact, maskBare };
}

function maskJsonValue(
  v: unknown,
  maskExact: Set<string>,
  maskBare: Set<string>,
  path: string,
  depth: number,
): unknown {
  if (Array.isArray(v)) {
    return v.map((e) => maskJsonValue(e, maskExact, maskBare, path, depth));
  }
  if (!isPlainRecord(v)) return v;
  if (depth >= MAX_MASK_DEPTH) return undefined;

  const out: Record<string, unknown> = {};
  for (const [k, val] of Object.entries(v)) {
    if (FORBIDDEN_PROTO_KEYS.has(k)) continue;
    const p = path ? `${path}.${k}` : k;
    if (maskExact.has(p) || maskBare.has(k)) {
      out[k] = '[REDACTED]';
      continue;
    }
    const mv = maskJsonValue(val, maskExact, maskBare, p, depth + 1);
    if (mv !== undefined) out[k] = mv;
  }
  return out;
}

function filterJsonPayload(
  payload: unknown,
  allowedFields: string[],
  maskFields?: string[],
): unknown {
  const opts = maskFields ? { mask_fields: maskFields } : undefined;
  if (Array.isArray(payload) && payload.every((el) => isPlainRecord(el))) {
    return filterRows(payload, allowedFields, opts).filtered;
  }
  if (isPlainRecord(payload)) {
    return filterRows([payload], allowedFields, opts).filtered[0] ?? {};
  }
  return payload;
}

function transformJsonPayload(
  payload: unknown,
  allowedFields: string[] | undefined,
  maskFields: string[] | undefined,
): unknown {
  if (allowedFields !== undefined) {
    return filterJsonPayload(payload, allowedFields, maskFields);
  }
  if (maskFields && maskFields.length > 0) {
    const { maskExact, maskBare } = compileMaskRules(maskFields);
    return maskJsonValue(payload, maskExact, maskBare, '', 0);
  }
  return payload;
}

function transformJsonText(
  rawText: string,
  fieldLabel: string,
  allowedFields: string[] | undefined,
  maskFields: string[] | undefined,
  nonJsonPolicy: 'deny' | 'allow',
): string {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    if (nonJsonPolicy === 'deny') {
      throw Errors.dataPolicy(
        `MCP response ${fieldLabel} is non-JSON plain text while output filtering is enforced (set nonJsonTextPolicy='allow' to override)`,
      );
    }
    return rawText;
  }
  if (isPlainRecord(parsed)) {
    return JSON.stringify(transformJsonPayload(parsed, allowedFields, maskFields));
  }
  if (Array.isArray(parsed)) {
    if (parsed.every(isPlainRecord)) {
      return JSON.stringify(transformJsonPayload(parsed, allowedFields, maskFields));
    }
    if (nonJsonPolicy === 'deny') {
      throw Errors.dataPolicy(
        `MCP response ${fieldLabel} contains mixed/unstructured array elements while output filtering is enforced (set nonJsonTextPolicy='allow' to override)`,
      );
    }
    const safeMixed = parsed.map((el) =>
      isPlainRecord(el) ? transformJsonPayload(el, allowedFields, maskFields) : el,
    );
    return JSON.stringify(safeMixed);
  }
  if (nonJsonPolicy === 'deny') {
    throw Errors.dataPolicy(
      `MCP response ${fieldLabel} is an unstructured JSON primitive while output filtering is enforced (set nonJsonTextPolicy='allow' to override)`,
    );
  }
  return rawText;
}

/**
 * Structural MCP CallTool middleware: enforces policy, effects, and approvals before
 * invoking `next`, filters JSON inside `content[].text`, `content[].resource.text`,
 * and `structuredContent`, and optionally attaches the signed Ed25519 receipt in
 * `_meta.boundary_receipt`.
 */
export function createMcpToolGuard(
  boundary: Boundary,
  contextResolver: (req: McpCallToolRequest) => McpGuardContext,
  opts?: McpGuardOpts,
): (
  req: McpCallToolRequest,
  next: (req: McpCallToolRequest) => Promise<McpCallToolResult>,
) => Promise<McpCallToolResult> {
  const attachReceipt = opts?.attachReceiptMeta ?? true;
  const returnErrResult = opts?.returnErrorResultOnDeny ?? false;
  const nonJsonPolicy = opts?.nonJsonTextPolicy ?? 'deny';

  return async (req, next) => {
    try {
      const ctx = contextResolver(req);
      const agentReq = mcpToRequest(
        {
          tool: req.params.name,
          args: req.params.arguments,
          principal: ctx.principal,
          tenant: ctx.tenant,
          purpose: ctx.purpose,
          idempotency_key: ctx.idempotency_key,
          approval_token: ctx.approval_token,
        },
        false,
      );

      const res = await boundary.engine.executeLive<McpCallToolResult>(agentReq, async (execCtx) => {
        const rawResult = await next(req);
        const allowedFields = execCtx.capability.constraints?.allowed_fields;
        const maskFields = execCtx.capability.constraints?.mask_fields;
        const hasProjection = allowedFields !== undefined;
        const hasMask = Array.isArray(maskFields) && maskFields.length > 0;

        if (!hasProjection && !hasMask) {
          return { rows: [], raw: rawResult };
        }

        const filteredContent = (rawResult.content ?? []).map((item) => {
          if (item.type === 'text' && typeof item.text === 'string') {
            const text = transformJsonText(item.text, 'content[].text', allowedFields, maskFields, nonJsonPolicy);
            return text === item.text ? item : { ...item, text };
          }
          if (item.type === 'resource' && item.resource !== null && typeof item.resource === 'object' && !Array.isArray(item.resource)) {
            const resObj = item.resource as Record<string, unknown>;
            if ('blob' in resObj && resObj.blob !== undefined && hasProjection && nonJsonPolicy === 'deny') {
              throw Errors.dataPolicy(
                `MCP response content[].resource.blob is binary data while allowed_fields is enforced (set nonJsonTextPolicy='allow' to override)`,
              );
            }
            if (typeof resObj.text === 'string') {
              const text = transformJsonText(
                resObj.text,
                'content[].resource.text',
                allowedFields,
                maskFields,
                nonJsonPolicy,
              );
              return text === resObj.text ? item : { ...item, resource: { ...resObj, text } };
            }
            if ('blob' in resObj && resObj.blob !== undefined) {
              return item;
            }
          }
          if (hasProjection && nonJsonPolicy === 'deny') {
            throw Errors.dataPolicy(
              `MCP response content[] contains non-text block '${item.type}' while allowed_fields is enforced (set nonJsonTextPolicy='allow' to override)`,
            );
          }
          return item;
        });

        const filteredStructured = rawResult.structuredContent
          ? (transformJsonPayload(rawResult.structuredContent, allowedFields, maskFields) as Record<string, unknown>)
          : undefined;

        const filteredResult: McpCallToolResult = {
          ...rawResult,
          content: filteredContent,
          ...(filteredStructured !== undefined ? { structuredContent: filteredStructured } : {}),
        };
        return { rows: [], raw: filteredResult };
      });

      const out = res.raw!;
      if (!attachReceipt) return out;
      return {
        ...out,
        _meta: {
          ...(out._meta ?? {}),
          boundary_receipt: res.receipt as Receipt,
        },
      };
    } catch (e) {
      if (returnErrResult && e instanceof BoundaryError) {
        return {
          isError: true,
          content: [{ type: 'text', text: `[${e.code}] ${e.message}` }],
        };
      }
      throw e;
    }
  };
}
