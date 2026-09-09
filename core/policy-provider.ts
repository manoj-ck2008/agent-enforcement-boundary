// Policy-provider abstraction (§12): own Capability+Context+Resource+Policy+Decision+Transformation
// core; external engines (Cedar/OPA-CEL) plug in as evaluators. v0.2 ships JSON-native only.
import type { AgentRequest, Evaluation, PolicyFile } from './types.js';
import { evaluate as evaluateJson } from './policy.js';

export interface PolicyContext {
  environment?: Record<string, unknown>;
  now?: number;
}

export interface PolicyProvider {
  readonly name: string;
  evaluate(policy: PolicyFile, req: AgentRequest, ctx?: PolicyContext): Evaluation;
}

/** Built-in JSON-native provider (ADR-0002). Deterministic, forbid-wins, default-deny. */
export const jsonPolicyProvider: PolicyProvider = {
  name: 'json-native-v1',
  evaluate: (policy, req) => evaluateJson(policy, req),
};

/**
 * Future providers implement this interface without changing the enforcement lifecycle:
 * - `cedar`: map Capability+Resource+Context to Cedar entities + policies (needs Cedar schema/toolchain)
 * - `rego`: ship policy bundle to OPA sidecar; boundary keeps transform/filter/effect/receipt
 * - `cel`: embed CEL for `when` expressions; keep forbid-wins wrapper
 * Selection rule (ADR-0002/0005): integrate where good enough; own enforcement semantics always.
 */
export function selectProvider(name = 'json-native-v1'): PolicyProvider {
  if (name === 'json-native-v1') return jsonPolicyProvider;
  throw new Error(`unknown policy provider ${name} (available: json-native-v1; cedar/rego/cel are roadmap, not vendored)`);
}
