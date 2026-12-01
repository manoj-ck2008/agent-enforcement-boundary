// TypeScript SDK: drop-in runtime guard + policy/transform/receipt primitives.
// Mirrors Python SDK semantics; contract tests in tests/sdk-contract.test.ts.
export type {
  Capability,
  PolicyFile,
  PolicyRule,
  AgentRequest,
  Evaluation,
  Receipt,
  Decision,
  Classification,
  EffectType,
  ActionState,
} from '../../../core/types.js';
export {
  createBoundary,
  type Boundary,
  type CreateBoundaryOpts,
  type GuardToolResult,
  type GuardQueryRequest,
  type GuardQueryResult,
  type GuardFetchResult,
  type FetchLike,
} from './guard.js';
export { BoundaryError, Errors } from '../../../core/errors.js';
export {
  evaluate,
  validatePolicy,
  lintPolicy,
  explain,
  tracePolicy,
  diffPolicies,
  policyHash,
} from '../../../core/policy.js';
export { narrowSelect, filterRows, parseSelect } from '../../../core/transform.js';
export { isAttenuated, isTemporallyValid, validateCapability, capabilityHash } from '../../../core/capability.js';
export { verifyReceipt, signReceipt, generateEd25519, defaultExpiry } from '../../../core/receipts.js';
export {
  BoundaryEngine,
  type EngineOpts,
  type EngineResult,
  type LiveExecutorContext,
  type LiveExecutorOutput,
  type LiveEngineResult,
} from '../../../core/engine.js';
export { checkSsrf, httpToRequest, enforceHttp, type HttpOutbound } from '../../../adapters/http.js';
export { mcpToRequest, validateMcpCall, filterMcpOutput, enforceMcp, type McpToolCall } from '../../../adapters/mcp.js';
export { pgNarrow, pgFilter, pgExplain, validatePgOpts, type PgOpts } from '../../../adapters/postgres.js';
export { delegate, delegatedPrincipal } from '../../../adapters/a2a.js';
export { makeAuditEvent, redactObject } from '../../../core/audit.js';

/** Convenience: simulate a request against a policy (no execution). */
import { evaluate as evalPolicy, policyHash as ph } from '../../../core/policy.js';
import type { AgentRequest, PolicyFile } from '../../../core/types.js';
export function simulate(policy: PolicyFile, req: AgentRequest) {
  const e = evalPolicy(policy, req);
  return { ...e, policy_hash: ph(policy) };
}
