import type { Capability, Principal } from '../core/types.js';
import { isAttenuated, isTemporallyValid } from '../core/capability.js';
import { checkDelegation, validatePrincipalId, validateTenant } from '../core/identity.js';
import { Errors } from '../core/errors.js';

/** A2A adapter: delegation chain with attenuation enforcement. */
export function delegate(
  parent: Capability,
  child: Capability,
  opts?: { delegateId?: string; parentTenant?: string; childTenant?: string; trustedWiden?: boolean; now?: number },
): Capability {
  const now = opts?.now ?? Date.now();
  if (!isTemporallyValid(parent, now)) throw Errors.policy(`delegation denied: parent capability ${parent.id} expired or not yet valid`);
  if (!isTemporallyValid(child, now)) throw Errors.policy(`delegation denied: child capability ${child.id} expired or not yet valid`);
  if (!isAttenuated(child, parent)) {
    throw Errors.policy(`delegation denied: child authority exceeds parent (I3). parent=${parent.id} child=${child.id}`);
  }
  // F13: tenant scoping is mandatory; a missing tenant must never skip the check.
  if (opts?.parentTenant === undefined || opts?.childTenant === undefined) {
    throw Errors.policy('delegation denied: parentTenant and childTenant are required (no implicit same-tenant)');
  }
  validateTenant(opts.parentTenant);
  validateTenant(opts.childTenant);
  const parentScopeTenant = parent.resource.scope?.tenant;
  if (parentScopeTenant && parentScopeTenant !== opts.parentTenant) {
    throw Errors.policy(`delegation denied: parentTenant (${opts.parentTenant}) disagrees with parent scope (${parentScopeTenant})`);
  }
  checkDelegation(opts.parentTenant, opts.childTenant, opts.trustedWiden);
  const principalId = opts.delegateId ?? child.principal.id;
  validatePrincipalId(principalId);
  return {
    ...child,
    policy_version: parent.policy_version,
    principal: { ...child.principal, id: principalId },
  };
}

/** Build delegated principal record preserving origin lineage (confused-deputy defense). */
export function delegatedPrincipal(
  parentAgent: string,
  delegateAgent: string,
  chain: string[] = [],
  tenant?: string,
): Principal {
  if (!parentAgent || !delegateAgent) throw Errors.policy('delegation requires parent + delegate ids');
  validatePrincipalId(parentAgent);
  validatePrincipalId(delegateAgent);
  for (const id of chain) validatePrincipalId(id);
  if (tenant !== undefined) validateTenant(tenant);
  return {
    id: delegateAgent,
    type: 'agent',
    ...(tenant !== undefined ? { tenant } : {}),
    delegated_from: [...chain, parentAgent],
  };
}
