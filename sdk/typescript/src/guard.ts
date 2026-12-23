import { createHash, randomUUID } from 'node:crypto';
import { BoundaryEngine } from '../../../core/engine.js';
import { Errors } from '../../../core/errors.js';
import { evaluate, explain, policyHash, validatePolicy } from '../../../core/policy.js';
import { filterRows, maskJsonFields } from '../../../core/transform.js';
import { generateEd25519, verifyReceipt } from '../../../core/receipts.js';
import type { AgentRequest, AuditEvent, Capability, Classification, Evaluation, PolicyFile, Receipt } from '../../../core/types.js';
import type { LogLevel } from '../../../core/logger.js';
import type { BoundaryStore } from '../../../core/store.js';
import type { PolicyProvider } from '../../../core/policy-provider.js';
import { checkSsrf, resolveAndCheckSsrf, httpToRequest, type HttpOutbound } from '../../../adapters/http.js';
import { mcpToRequest, type McpToolCall } from '../../../adapters/mcp.js';
import { guardToolMap, type ExecutableTool, type GuardedToolMap, type ToolContextInput } from '../../../adapters/ai-sdk.js';

export interface CreateBoundaryOpts {
  policy: PolicyFile;
  privateKeyPem?: string;
  publicKeyPem?: string;
  kid?: string;
  runtimeIdentity?: string;
  sinkMax?: Classification;
  effectSnapshotPath?: string;
  allowUnlistedHttpEgress?: boolean;
  approvalPublicKeyPem?: string;
  logLevel?: LogLevel;
  onAuditEvent?: (event: AuditEvent) => void;
  store?: BoundaryStore;
  policyProvider?: PolicyProvider;
}

export interface GuardToolResult<T = unknown> {
  data: T;
  receipt: Receipt;
  decision: string;
  removedFields: string[];
  trace: { from: string; to: string }[];
  replayed: boolean;
  cachedOutputOmitted?: boolean;
}

export interface GuardQueryRequest {
  principal: string;
  tenant?: string;
  purpose?: string;
  operation?: string;
  resource?: string;
  sql: string;
  args?: Record<string, unknown>;
  classification?: Classification;
  destination?: string;
  idempotency_key?: string;
  approval_token?: import('../../../core/approval.js').ApprovalToken;
}

export interface GuardQueryResult {
  rows: Record<string, unknown>[];
  effectiveSql: string;
  removedSqlFields: string[];
  removedResponseFields: string[];
  receipt: Receipt;
  decision: string;
  replayed: boolean;
}

export interface GuardFetchResult<TResponse = Response> {
  response: TResponse;
  receipt: Receipt;
  decision: string;
  replayed: boolean;
  cachedOutputOmitted?: boolean;
}

export type FetchLike<TResponse = Response> = (
  input: string,
  init: { method: string; headers: Record<string, string>; body?: string; redirect: 'manual' },
) => Promise<TResponse> | TResponse;

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function hasFieldConstraints(cap: Capability): boolean {
  return cap.constraints?.allowed_fields !== undefined;
}

interface SerializedHttpResponse {
  __boundary_http_snapshot: true;
  status: number;
  statusText: string;
  headers: Record<string, string>;
  bodyText: string;
}

function isSerializedHttpResponse(v: unknown): v is SerializedHttpResponse {
  return typeof v === 'object' && v !== null && (v as SerializedHttpResponse).__boundary_http_snapshot === true;
}

function restoreResponse(snap: SerializedHttpResponse): Response {
  const nullBody = [204, 205, 304].includes(snap.status) && snap.bodyText.length === 0;
  return new Response(nullBody ? null : snap.bodyText, {
    status: snap.status,
    statusText: snap.statusText,
    headers: snap.headers,
  });
}

function isFetchResponseLike(v: unknown): v is Response {
  return (
    typeof v === 'object' &&
    v !== null &&
    typeof (v as Response).status === 'number' &&
    typeof (v as Response).clone === 'function' &&
    typeof (v as Response).text === 'function'
  );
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
  guardTools<TTools extends Record<string, ExecutableTool>>(
    tools: TTools,
    contextOrResolver: ToolContextInput,
  ): GuardedToolMap<TTools>;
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
    runtimeIdentity: opts.runtimeIdentity ?? 'boundary-sdk-v1.0',
    sinkMax: opts.sinkMax,
    effectSnapshotPath: opts.effectSnapshotPath,
    allowUnlistedHttpEgress: opts.allowUnlistedHttpEgress,
    approvalPublicKeyPem: opts.approvalPublicKeyPem,
    logLevel: opts.logLevel ?? (process.env.BOUNDARY_LOG_LEVEL as LogLevel | undefined) ?? 'silent',
    onAuditEvent: opts.onAuditEvent,
    store: opts.store,
    policyProvider: opts.policyProvider,
  });

  const boundary: Boundary = {
    engine,
    publicKeyPem,

    async guardTool<T = unknown>(
      call: McpToolCall,
      handler: (args: Record<string, unknown>) => Promise<T> | T,
    ): Promise<GuardToolResult<T>> {
      const req = mcpToRequest(call, call.deduplicateByArgs ?? false);
      let isArrayResult = false;
      let isObjectResult = false;

      const res = await engine.executeLive<T>(req, async (ctx) => {
        const output = await handler(call.args ?? {});
        const constraints = ctx.capability.constraints;
        if (constraints?.allowed_fields === undefined && constraints?.mask_fields?.length) {
          return { rows: [], raw: maskJsonFields(output, constraints.mask_fields) as T };
        }
        if (hasFieldConstraints(ctx.capability)) {
          if (Array.isArray(output) && output.every((item) => isPlainRecord(item))) {
            isArrayResult = true;
            return { rows: output as Record<string, unknown>[], raw: output };
          }
          if (Array.isArray(output) && output.some((item) => isPlainRecord(item))) {
            const allowed = ctx.capability.constraints?.allowed_fields ?? [];
            const maskFields = ctx.capability.constraints?.mask_fields;
            const filteredMixed = output.map((item) =>
              isPlainRecord(item)
                ? (filterRows([item], allowed, maskFields ? { mask_fields: maskFields } : undefined).filtered[0] ?? {})
                : item,
            );
            return { rows: [], raw: filteredMixed as unknown as T };
          }
          if (isPlainRecord(output)) {
            isObjectResult = true;
            return { rows: [output], raw: output };
          }
        }
        return { rows: [], raw: output };
      });

      let data: T;
      if (res.replayed && hasFieldConstraints(res.capability)) {
        if (Array.isArray(res.raw) && res.raw.every((item) => isPlainRecord(item))) {
          data = (res.filtered_rows ?? []) as unknown as T;
        } else if (isPlainRecord(res.raw)) {
          data = ((res.filtered_rows ?? [])[0] ?? {}) as unknown as T;
        } else {
          data = res.raw as T;
        }
      } else if (res.replayed && res.capability.constraints?.mask_fields?.length) {
        data = maskJsonFields(res.raw, res.capability.constraints.mask_fields) as T;
      } else if (isArrayResult) {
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
        replayed: res.replayed,
        ...(res.cached_output_omitted ? { cachedOutputOmitted: true } : {}),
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
        ...(req.args !== undefined ? { args: req.args } : {}),
        classification: req.classification ?? 'INTERNAL',
        destination: req.destination,
        ...(req.idempotency_key ? { idempotency_key: req.idempotency_key } : {}),
        ...(req.approval_token ? { approval_token: req.approval_token } : {}),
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
        replayed: res.replayed,
      };
    },

    async guardFetch<TResponse = Response>(
      req: HttpOutbound,
      fetchImpl?: FetchLike<TResponse>,
    ): Promise<GuardFetchResult<TResponse>> {
      const agentReq = httpToRequest(req);
      const shouldResolveDns = req.lookupFn !== undefined || req.resolveDns === true || fetchImpl === undefined;
      const runner: FetchLike<TResponse> = fetchImpl ?? ((input, init) => globalThis.fetch(input, init) as Promise<TResponse>);

      const res = await engine.executeLive<TResponse | SerializedHttpResponse>(agentReq, async (ctx) => {
        if (shouldResolveDns) {
          await resolveAndCheckSsrf(req.url, { allowPrivate: req.allowPrivate, lookupFn: req.lookupFn });
        }
        const args = ctx.request.args as { url: string; headers: Record<string, string>; body: unknown };
        let currentMethod = req.method.toUpperCase();
        let currentUrl = args.url;
        let currentHeaders = { ...args.headers };
        let body: string | undefined;
        if (args.body !== null && args.body !== undefined && currentMethod !== 'GET') {
          body = typeof args.body === 'string' ? args.body : JSON.stringify(args.body);
          if (!Object.keys(currentHeaders).some((k) => k.toLowerCase() === 'content-type')) {
            currentHeaders['content-type'] = 'application/json';
          }
        }

        const maxRedirects = req.followRedirects ? Math.min(Math.max(req.maxRedirects ?? 5, 0), 5) : 0;
        let response = await runner(currentUrl, { method: currentMethod, headers: currentHeaders, body, redirect: 'manual' });
        let hops = 0;

        while (req.followRedirects && hops < maxRedirects && response && typeof response === 'object' && 'status' in response) {
          const status = (response as unknown as Response).status;
          const headersObj = (response as unknown as Response).headers;
          const location = headersObj && typeof headersObj.get === 'function' ? headersObj.get('location') : null;
          if (![301, 302, 303, 307, 308].includes(status) || !location) break;

          hops++;
          const nextUrl = new URL(location, currentUrl).toString();
          checkSsrf(nextUrl, req.allowPrivate ?? false);

          const nextHost = new URL(nextUrl).hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
          const allowlist = ctx.capability.egress?.allowed_destinations;
          const normalizedAllowlist = allowlist?.map((d) => d.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, ''));
          if (normalizedAllowlist !== undefined && !normalizedAllowlist.includes(nextHost)) {
            throw Errors.dataPolicy(`egress denied on redirect: ${nextHost} not in capability destinations [${allowlist!.join(', ')}]`);
          }
          if (normalizedAllowlist === undefined && !opts.allowUnlistedHttpEgress) {
            throw Errors.dataPolicy(`egress denied on redirect: ${nextHost} requires explicit egress.allowed_destinations`);
          }
          if (shouldResolveDns) {
            await resolveAndCheckSsrf(nextUrl, { allowPrivate: req.allowPrivate, lookupFn: req.lookupFn });
          }

          if (new URL(currentUrl).origin !== new URL(nextUrl).origin) {
            currentHeaders = {};
          }
          let nextMethod = currentMethod;
          if (status === 303 || ((status === 301 || status === 302) && currentMethod === 'POST')) {
            nextMethod = 'GET';
            body = undefined;
          }
          if (nextMethod !== currentMethod) {
            const hopReq: AgentRequest = {
              ...ctx.request,
              operation: `http.${nextMethod.toLowerCase()}`,
              destination: nextHost,
              args: { url: nextUrl, headers: currentHeaders, body: body ?? null },
            };
            const hopEval = opts.policyProvider
              ? opts.policyProvider.evaluate(opts.policy, hopReq)
              : evaluate(opts.policy, hopReq);
            if (hopEval.decision !== 'ALLOW' && hopEval.decision !== 'TRANSFORM') {
              throw Errors.auth(`redirect method change (${currentMethod} -> ${nextMethod}) denied: ${hopEval.reason}`);
            }
            const hopAllow = hopEval.capability?.egress?.allowed_destinations?.map((d) =>
              d.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, ''),
            );
            if (hopAllow !== undefined && !hopAllow.includes(nextHost)) {
              throw Errors.dataPolicy(`egress denied on redirect after method change: ${nextHost} not allowed`);
            }
            if (hopAllow === undefined && !opts.allowUnlistedHttpEgress) {
              throw Errors.dataPolicy(`egress denied on redirect after method change: ${nextHost} requires explicit allowlist`);
            }
          }
          currentMethod = nextMethod;
          currentUrl = nextUrl;
          response = await runner(currentUrl, { method: currentMethod, headers: currentHeaders, body, redirect: 'manual' });
        }

        const effType = ctx.capability.effects?.type ?? 'READ';
        const isWrite = effType !== 'READ' && effType !== 'OBSERVE';
        if (isFetchResponseLike(response)) {
          const hdrs: Record<string, string> = {};
          if (response.headers && typeof response.headers.forEach === 'function') {
            response.headers.forEach((v, k) => {
              hdrs[k] = v;
            });
          }
          if (isWrite) {
            const bodyText = await response.clone().text();
            const snap: SerializedHttpResponse = {
              __boundary_http_snapshot: true,
              status: response.status,
              statusText: response.statusText,
              headers: hdrs,
              bodyText,
            };
            return { rows: [], raw: snap };
          }
          const cloned = response.clone();
          const bodySha = typeof cloned.arrayBuffer === 'function'
            ? createHash('sha256').update(Buffer.from(await cloned.arrayBuffer())).digest('hex')
            : createHash('sha256').update(await cloned.text(), 'utf8').digest('hex');
          return {
            rows: [],
            raw: response,
            outputHashPayload: {
              status: response.status,
              statusText: response.statusText,
              headers: hdrs,
              body_sha256: bodySha,
            },
          };
        }

        return { rows: [], raw: response };
      });

      const finalResponse = isSerializedHttpResponse(res.raw)
        ? (restoreResponse(res.raw) as unknown as TResponse)
        : (res.raw as TResponse);

      return {
        response: finalResponse,
        receipt: res.receipt!,
        decision: res.decision,
        replayed: res.replayed,
        ...(res.cached_output_omitted ? { cachedOutputOmitted: true } : {}),
      };
    },

    guardTools<TTools extends Record<string, ExecutableTool>>(
      tools: TTools,
      contextOrResolver: ToolContextInput,
    ): GuardedToolMap<TTools> {
      return guardToolMap(boundary, tools, contextOrResolver);
    },

    verifyReceipt(receipt: Receipt): boolean {
      return verifyReceipt(receipt, publicKeyPem!);
    },

    simulate(req: AgentRequest): Evaluation {
      return opts.policyProvider ? opts.policyProvider.evaluate(opts.policy, req) : evaluate(opts.policy, req);
    },

    explain(req: AgentRequest): string {
      const ev = opts.policyProvider ? opts.policyProvider.evaluate(opts.policy, req) : evaluate(opts.policy, req);
      return explain(ev, policyHash(opts.policy));
    },
  };
  return boundary;
}
