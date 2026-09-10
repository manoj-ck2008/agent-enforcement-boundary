import type { Capability } from '../core/types.js';
import { isAttenuated, isTemporallyValid } from '../core/capability.js';
import { checkDelegation } from '../core/identity.js';
import { Errors } from '../core/errors.js';

/** A2A adapter: delegation chain with attenuation enforcement. */
export function delegate(
  parent: Capability,
  child: Capability,
  opts?: { delegateId?: string; parentTenant?: string; childTenant?: string; trustedWiden?: boolean },
): Capability {
  if (!isTemporallyValid(parent)) throw Errors.policy(`delegation denied: parent capability ${parent.id} expired`);
  if (!isAttenuated(child, parent)) {
    throw Errors.policy(`delegation denied: child authority exceeds parent (I3). parent=${parent.id} child=${child.id}`);
  }
  // F13: tenant scoping is mandatory — a missing tenant MUST NOT skip the check.
  if (opts?.parentTenant === undefined || opts?.childTenant === undefined) {
    throw Errors.policy('delegation denied: parentTenant and childTenant are required (no implicit same-tenant)');
  }
  checkDelegation(opts.parentTenant, opts.childTenant, opts.trustedWiden);
  return {
    ...child,
    policy_version: parent.policy_version,
    principal: { ...child.principal },
  };
}

/** Build delegated principal record preserving origin lineage (confused-deputy defense). */
export function delegatedPrincipal(parentAgent: string, delegateAgent: string, chain: string[] = []): { id: string; type: string; delegated_from: string[] } {
  if (!parentAgent || !delegateAgent) throw Errors.policy('delegation requires parent + delegate ids');
  return { id: delegateAgent, type: 'agent', delegated_from: [...chain, parentAgent] };
}
