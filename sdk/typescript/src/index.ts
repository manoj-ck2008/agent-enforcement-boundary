// TypeScript SDK (v0.2, EXPERIMENTAL): real typed surface over engine shapes.
// Mirrors Python SDK semantics; contract tests in tests/sdk-contract.test.ts.
export type { Capability, PolicyFile, AgentRequest, Evaluation, Receipt, Decision, Classification } from '../../../core/types.js';
export { evaluate, validatePolicy, lintPolicy, explain, tracePolicy, diffPolicies, policyHash } from '../../../core/policy.js';
export { narrowSelect, filterRows, parseSelect } from '../../../core/transform.js';
export { isAttenuated, isTemporallyValid, validateCapability, capabilityHash } from '../../../core/capability.js';
export { verifyReceipt, signReceipt, generateEd25519, defaultExpiry } from '../../../core/receipts.js';
export { BoundaryEngine } from '../../../core/engine.js';
export { checkSsrf, httpToRequest, enforceHttp } from '../../../adapters/http.js';
export { mcpToRequest, validateMcpCall, filterMcpOutput, enforceMcp } from '../../../adapters/mcp.js';
export { pgNarrow, pgFilter, pgExplain, validatePgOpts } from '../../../adapters/postgres.js';
export { delegate, delegatedPrincipal } from '../../../adapters/a2a.js';
export { makeAuditEvent, redactObject } from '../../../core/audit.js';

/** Convenience: simulate a request against a policy (no execution). */
import { evaluate as evalPolicy, policyHash as ph } from '../../../core/policy.js';
import type { AgentRequest, PolicyFile } from '../../../core/types.js';
export function simulate(policy: PolicyFile, req: AgentRequest) {
  const e = evalPolicy(policy, req);
  return { ...e, policy_hash: ph(policy) };
}
