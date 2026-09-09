import { randomUUID } from 'node:crypto';
import { BoundaryEngine } from '../core/engine.js';
import type { AgentRequest } from '../core/types.js';
import { Errors } from '../core/errors.js';
import { filterRows } from '../core/transform.js';

/** MCP adapter: tool interception with identity propagation + output filtering. */
export interface McpToolCall { tool: string; args?: Record<string, unknown>; principal: string; tenant?: string; purpose?: string }

const TOOL_RE = /^[A-Za-z0-9_.-]{1,128}$/;
const MAX_ARGS_BYTES = 64 * 1024;

export function validateMcpCall(call: McpToolCall): void {
  if (!TOOL_RE.test(call.tool)) throw Errors.policy(`MCP tool denied: unsafe name ${call.tool.slice(0, 64)}`);
  if (!call.principal || call.principal.length > 256) throw Errors.policy('MCP principal invalid');
  const bytes = Buffer.byteLength(JSON.stringify(call.args ?? {}), 'utf8');
  if (bytes > MAX_ARGS_BYTES) throw Errors.policy(`MCP args exceed 64KB bound (${bytes} bytes)`);
}

export function mcpToRequest(call: McpToolCall): AgentRequest {
  validateMcpCall(call);
  return {
    action_id: `mcp-${randomUUID()}`,
    principal: { type: 'agent', id: call.principal, tenant: call.tenant ?? 'default' },
    purpose: call.purpose,
    resource: 'mcp-tool',
    operation: call.tool,
    args: call.args,
    classification: 'INTERNAL',
    idempotency_key: `mcp:${call.tool}:${Buffer.byteLength(JSON.stringify(call.args ?? {}), 'utf8')}:${call.principal}`,
  };
}

/** Filter untrusted tool output through capability allowlist before it reaches model context. */
export function filterMcpOutput(rows: Record<string, unknown>[], allowedFields: string[]): Record<string, unknown>[] {
  return filterRows(rows, allowedFields).filtered;
}

export function enforceMcp(engine: BoundaryEngine, call: McpToolCall) {
  return engine.execute(mcpToRequest(call), []);
}
