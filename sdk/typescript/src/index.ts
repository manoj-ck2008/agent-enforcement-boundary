// TypeScript SDK: drop-in runtime guard + policy/transform/receipt primitives.
// Mirrors Python SDK semantics; contract tests in tests/sdk-contract.test.ts.
export type {
  Principal,
  Capability,
  PolicyFile,
  PolicyRule,
  ArgPredicate,
  AgentRequest,
  Evaluation,
  Receipt,
  Decision,
  Classification,
  EffectType,
  ActionState,
  AuditEvent,
  AuditEventType,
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
  createApprovalToken,
  verifyApprovalToken,
  computeRequestInputHash,
  type ApprovalToken,
  type CreateApprovalOpts,
} from '../../../core/approval.js';
export {
  evaluate,
  validatePolicy,
  lintPolicy,
  explain,
  tracePolicy,
  diffPolicies,
  diffPoliciesWithImpact,
  policyHash,
  type PolicyImpactItem,
} from '../../../core/policy.js';
export { narrowSelect, filterRows, parseSelect, parseSelectAst, serializeSelectAst, type SelectAst, type NarrowOpts, type FilterRowsOpts } from '../../../core/transform.js';
export { isAttenuated, isTemporallyValid, validateCapability, capabilityHash } from '../../../core/capability.js';
export {
  verifyReceipt,
  verifyReceiptChain,
  signReceipt,
  generateEd25519,
  defaultExpiry,
  hashValue,
  type VerifyReceiptOpts,
  type VerifyReceiptChainOpts,
  type ReceiptChainVerification,
} from '../../../core/receipts.js';
export {
  MemoryBoundaryStore,
  JsonFileBoundaryStore,
  type BoundaryStore,
  type AsyncBoundaryStore,
  type ReceiptChainHead,
} from '../../../core/store.js';
export {
  jsonPolicyProvider,
  selectProvider,
  type PolicyProvider,
  type PolicyContext,
} from '../../../core/policy-provider.js';
export { type LogLevel } from '../../../core/logger.js';
export {
  BoundaryEngine,
  type EngineOpts,
  type EngineResult,
  type LiveExecutorContext,
  type LiveExecutorOutput,
  type LiveEngineResult,
} from '../../../core/engine.js';
export { checkSsrf, resolveAndCheckSsrf, httpToRequest, enforceHttp, type HttpOutbound, type DnsLookupFn } from '../../../adapters/http.js';
export {
  mcpToRequest,
  validateMcpCall,
  filterMcpOutput,
  enforceMcp,
  createMcpToolGuard,
  type McpToolCall,
  type McpCallToolRequest,
  type McpCallToolResult,
  type McpContentItem,
  type McpGuardContext,
  type McpGuardOpts,
} from '../../../adapters/mcp.js';
export {
  pgNarrow,
  pgFilter,
  pgExplain,
  validatePgOpts,
  guardPgPool,
  type PgOpts,
  type PgQueryConfig,
  type SqlQueryable,
  type PgGuardContext,
} from '../../../adapters/postgres.js';
export {
  guardToolMap,
  type ExecutableTool,
  type GuardedTool,
  type GuardedToolMap,
  type ToolMapGuardContext,
  type ToolContextInput,
} from '../../../adapters/ai-sdk.js';
export { delegate, delegatedPrincipal } from '../../../adapters/a2a.js';
export { makeAuditEvent, redactObject, toOtelAttributes } from '../../../core/audit.js';
export {
  EffectLedger,
  saveLedgerToFile,
  loadLedgerFromFile,
  type EffectRecord,
  type EffectStage,
  type EffectLedgerOpts,
  type CachedEffectOutput,
  type DurableEffectStore,
} from '../../../core/effects.js';

/** Convenience: simulate a request against a policy (no execution). */
import { evaluate as evalPolicy, policyHash as ph } from '../../../core/policy.js';
import type { AgentRequest, PolicyFile } from '../../../core/types.js';
export function simulate(policy: PolicyFile, req: AgentRequest) {
  const e = evalPolicy(policy, req);
  return { ...e, policy_hash: ph(policy) };
}
