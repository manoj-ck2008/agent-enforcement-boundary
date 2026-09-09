import { BoundaryEngine } from '../core/engine.js';
import type { AgentRequest } from '../core/types.js';

/** MCP adapter: tool interception with identity propagation + output filtering. */
export interface McpToolCall { tool: string; args?: Record<string, unknown>; principal: string; tenant?: string; purpose?: string }

export function mcpToRequest(call: McpToolCall): AgentRequest {
  return {
    action_id: `mcp-${Date.now()}-${Math.random().toString(16).slice(2)}`,
    principal: { type: 'agent', id: call.principal, tenant: call.tenant ?? 'default' },
    purpose: call.purpose,
    resource: 'mcp-tool',
    operation: call.tool,
    args: call.args,
    classification: 'INTERNAL',
    idempotency_key: `mcp:${call.tool}:${JSON.stringify(call.args ?? {})}`,
  };
}

export function enforceMcp(engine: BoundaryEngine, call: McpToolCall) {
  return engine.execute(mcpToRequest(call), []);
}
