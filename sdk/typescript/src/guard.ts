import { randomUUID } from 'node:crypto';
import { BoundaryEngine } from '../../../core/engine.js';
import { Errors } from '../../../core/errors.js';
import { evaluate, explain, policyHash, validatePolicy } from '../../../core/policy.js';
import { generateEd25519, verifyReceipt } from '../../../core/receipts.js';
import type { AgentRequest, Capability, Classification, Evaluation, PolicyFile, Receipt } from '../../../core/types.js';
import { httpToRequest, type HttpOutbound } from '../../../adapters/http.js';
import { mcpToRequest, type McpToolCall } from '../../../adapters/mcp.js';

export interface CreateBoundaryOpts {
  policy: PolicyFile;
  privateKeyPem?: string;
  publicKeyPem?: string;
  kid?: string;
  runtimeIdentity?: string;
  sinkMax?: Classification;
  effectSnapshotPath?: string;
}

export interface GuardToolResult<T = unknown> {
  data: T;
  receipt: Receipt;
  decision: string;
  removedFields: string[];
  trace: { from: string; to: string }[];
}

export interface GuardQueryRequest {
  principal: string;
  tenant?: string;
  purpose?: string;
  operation?: string;
  resource?: string;
  sql: string;
  classification?: Classification;
  destination?: string;
}

export interface GuardQueryResult {
  rows: Record<string, unknown>[];
  effectiveSql: string;
  removedSqlFields: string[];
  removedResponseFields: string[];
  receipt: Receipt;
  decision: string;
}

export interface GuardFetchResult<TResponse = Response> {
  response: TResponse;
  receipt: Receipt;
  decision: string;
}

export type FetchLike<TResponse = Response> = (
  input: string,
  init: { method: string; headers: Record<string, string>; body?: string },
) => Promise<TResponse> | TResponse;

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function hasFieldConstraints(cap: Capability): boolean {
  return cap.constraints?.allowed_fields !== undefined;
}

export interface Boundary {
  readonly engine: BoundaryEngine;
  readonly publicKeyPem: string;
  guardTool<T = unknown>(
    call: McpToolCall,
    handler: (args: Record<string, unknown>) => Promise<T> | T,
  ): Promise<GuardToolResult<T>>;
  guardQuery(
    req: GuardQueryRequest,
    executor: (effectiveSql: string) => Promise<Record<string, unknown>[]> | Record<string, unknown>[],
  ): Promise<GuardQueryResult>;
  guardFetch<TResponse = Response>(
    req: HttpOutbound,
    fetchImpl?: FetchLike<TResponse>,
  ): Promise<GuardFetchResult<TResponse>>;
  verifyReceipt(receipt: Receipt): boolean;
  simulate(req: AgentRequest): Evaluation;
  explain(req: AgentRequest): string;
}

/**
 * Create a drop-in enforcement boundary wrapping tools, SQL executors, and outbound HTTP calls.
 * Generates an ephemeral in-memory Ed25519 keypair when `privateKeyPem` is omitted.
 */
export function createBoundary(opts: CreateBoundaryOpts): Boundary {
  const policyErrors = validatePolicy(opts.policy);
  if (policyErrors.length > 0) {
    throw Errors.policy(`invalid policy: ${policyErrors.join('; ')}`);
  }

  let privateKeyPem = opts.privateKeyPem;
  let publicKeyPem = opts.publicKeyPem;
  if (!privateKeyPem) {
    const generated = generateEd25519(opts.kid ?? 'boundary-ephemeral');
    privateKeyPem = generated.privateKey;
    publicKeyPem = generated.publicKey;
  } else if (!publicKeyPem) {
    throw Errors.config('publicKeyPem is required when supplying privateKeyPem');
  }

  const engine = new BoundaryEngine({
    policy: opts.policy,
    privateKeyPem,
    publicKeyPem,
    kid: opts.kid,
    runtimeIdentity: opts.runtimeIdentity ?? 'boundary-sdk-v0.5',
    sinkMax: opts.sinkMax,
    effectSnapshotPath: opts.effectSnapshotPath,
  });

  return {
    engine,
    publicKeyPem,

    async guardTool<T = unknown>(
      call: McpToolCall,
      handler: (args: Record<string, unknown>) => Promise<T> | T,
    ): Promise<GuardToolResult<T>> {
      const req = mcpToRequest(call);
      let isArrayResult = false;
      let isObjectResult = false;

      const res = await engine.executeLive<T>(req, async (ctx) => {
        const output = await handler(call.args ?? {});
        if (hasFieldConstraints(ctx.capability)) {
          if (Array.isArray(output) && output.every((item) => isPlainRecord(item))) {
            isArrayResult = true;
            return { rows: output as Record<string, unknown>[], raw: output };
          }
          if (isPlainRecord(output)) {
            isObjectResult = true;
            return { rows: [output], raw: output };
          }
        }
        return { rows: [], raw: output };
      });

      let data: T;
      if (isArrayResult) {
        data = (res.filtered_rows ?? []) as unknown as T;
      } else if (isObjectResult) {
        data = ((res.filtered_rows ?? [])[0] ?? {}) as unknown as T;
      } else {
        data = res.raw as T;
      }

      return {
        data,
        receipt: res.receipt!,
        decision: res.decision,
        removedFields: res.removed_response_fields,
        trace: res.trace,
      };
    },

    async guardQuery(
      req: GuardQueryRequest,
      executor: (effectiveSql: string) => Promise<Record<string, unknown>[]> | Record<string, unknown>[],
    ): Promise<GuardQueryResult> {
      const agentReq: AgentRequest = {
        action_id: `sql-${randomUUID()}`,
        principal: { type: 'agent', id: req.principal, tenant: req.tenant ?? 'default' },
        purpose: req.purpose,
        resource: req.resource ?? 'database',
        operation: req.operation ?? 'db.query',
        sql: req.sql,
        classification: req.classification ?? 'INTERNAL',
        destination: req.destination,
      };

      const res = await engine.executeLive(agentReq, async (ctx) => {
        const rows = await executor(ctx.effectiveSql ?? req.sql);
        return { rows };
      });

      return {
        rows: res.filtered_rows ?? [],
        effectiveSql: res.effective_sql ?? req.sql,
        removedSqlFields: res.removed_sql_fields,
        removedResponseFields: res.removed_response_fields,
        receipt: res.receipt!,
        decision: res.decision,
      };
    },

    async guardFetch<TResponse = Response>(
      req: HttpOutbound,
      fetchImpl?: FetchLike<TResponse>,
    ): Promise<GuardFetchResult<TResponse>> {
      const agentReq = httpToRequest(req);
      const runner: FetchLike<TResponse> = fetchImpl ?? ((input, init) => globalThis.fetch(input, init) as Promise<TResponse>);

      const res = await engine.executeLive<TResponse>(agentReq, async (ctx) => {
        const args = ctx.request.args as { url: string; headers: Record<string, string>; body: unknown };
        const method = req.method.toUpperCase();
        const hasBody = args.body !== null && args.body !== undefined && method !== 'GET';
        const headers = { ...args.headers };
        let body: string | undefined;
        if (hasBody) {
          body = typeof args.body === 'string' ? args.body : JSON.stringify(args.body);
          if (!Object.keys(headers).some((k) => k.toLowerCase() === 'content-type')) {
            headers['content-type'] = 'application/json';
          }
        }
        const response = await runner(args.url, { method, headers, body });
        return { rows: [], raw: response };
      });

      return {
        response: res.raw as TResponse,
        receipt: res.receipt!,
        decision: res.decision,
      };
    },

    verifyReceipt(receipt: Receipt): boolean {
      return verifyReceipt(receipt, publicKeyPem!);
    },

    simulate(req: AgentRequest): Evaluation {
      return evaluate(opts.policy, req);
    },

    explain(req: AgentRequest): string {
      return explain(evaluate(opts.policy, req), policyHash(opts.policy));
    },
  };
}
