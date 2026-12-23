import type { ApprovalToken } from '../core/approval.js';
import type { Boundary } from '../sdk/typescript/src/guard.js';

/** Structural AI-SDK / OpenAI / agent tool definition interface (zero peer dependencies). */
export interface ExecutableTool<TArgs = any, TOut = any> {
  description?: string;
  parameters?: unknown;
  inputSchema?: unknown;
  /** Optional explicit Boundary policy operation override (defaults to the tool map key). */
  operation?: string;
  execute?: (args: TArgs, options?: unknown) => Promise<TOut> | TOut;
  [k: string]: unknown;
}

export interface ToolMapGuardContext {
  principal: string;
  tenant?: string;
  purpose?: string;
  idempotency_key?: string;
  approval_token?: ApprovalToken;
}

export type ToolContextInput =
  | ToolMapGuardContext
  | ((toolName: string, args: Record<string, unknown>) => ToolMapGuardContext);

export type GuardedTool<TTool> = TTool extends { execute: (...args: infer TParams) => infer TOut }
  ? Omit<TTool, 'execute'> & { execute: (...args: TParams) => Promise<Awaited<TOut>> }
  : TTool;

export type GuardedToolMap<TTools extends Record<string, ExecutableTool>> = {
  [K in keyof TTools]: GuardedTool<TTools[K]>;
};

/**
 * Wrap a map of AI SDK / agent tools (`{ searchCustomer: { description, inputSchema, execute }, ... }`)
 * in one call, preserving all schema metadata while enforcing policy, recursive response
 * filtering, idempotency, and cryptographic receipts around every `execute()`.
 */
export function guardToolMap<TTools extends Record<string, ExecutableTool>>(
  boundary: Boundary,
  tools: TTools,
  contextOrResolver: ToolContextInput,
): GuardedToolMap<TTools> {
  const wrapped: Record<string, ExecutableTool> = {};

  for (const [toolName, toolDef] of Object.entries(tools)) {
    if (!toolDef || typeof toolDef !== 'object') {
      wrapped[toolName] = toolDef;
      continue;
    }
    const origExecute = toolDef.execute;
    if (typeof origExecute !== 'function') {
      wrapped[toolName] = { ...toolDef };
      continue;
    }

    const opName = typeof toolDef.operation === 'string' && toolDef.operation.length > 0 ? toolDef.operation : toolName;

    wrapped[toolName] = {
      ...toolDef,
      async execute(args: Record<string, unknown>, options?: unknown) {
        const ctx =
          typeof contextOrResolver === 'function'
            ? contextOrResolver(opName, args ?? {})
            : contextOrResolver;
        const out = await boundary.guardTool(
          {
            tool: opName,
            args: args ?? {},
            principal: ctx.principal,
            tenant: ctx.tenant,
            purpose: ctx.purpose,
            idempotency_key: ctx.idempotency_key,
            approval_token: ctx.approval_token,
          },
          async (safeArgs) => origExecute.call(toolDef, safeArgs, options),
        );
        return out.data;
      },
    };
  }

  return wrapped as GuardedToolMap<TTools>;
}
