import type { Principal } from './types.js';
import { Errors } from './errors.js';

/** Identity model: never collapse human/agent/service/tool into one string. */
export interface IdentityContext {
  human?: string;
  agent: string;
  service?: string;
  tool?: string;
  tenant: string;
  region?: string;
  delegation_chain: string[];
}

export function resolveIdentity(p: Principal): IdentityContext {
  validatePrincipalId(p.id);
  if (p.tenant !== undefined) validateTenant(p.tenant);
  if (p.type === 'agent') {
    return { agent: p.id, tenant: p.tenant ?? 'default', region: p.region, delegation_chain: [...(p.delegated_from ?? [])] };
  }
  if (p.type === 'human') {
    return { human: p.id, agent: p.id, tenant: p.tenant ?? 'default', delegation_chain: [...(p.delegated_from ?? [])] };
  }
  return { agent: p.id, service: p.type === 'service' ? p.id : undefined, tool: p.type === 'tool' ? p.id : undefined, tenant: p.tenant ?? 'default', delegation_chain: [...(p.delegated_from ?? [])] };
}

/** U7: never trust user-provided identity strings without validation. */
export function validatePrincipalId(id: string): void {
  if (!id || typeof id !== 'string') throw Errors.policy('principal.id is required');
  if (id.length > 256) throw Errors.policy('principal.id exceeds 256 chars');
  // biome-ignore lint: control chars + DEL must not reach logs/receipts/tenant predicates
  if (/[\u0000-\u001F\u007F]/.test(id)) throw Errors.policy('principal.id contains control characters');
  if (!/^[A-Za-z0-9._:@=-]+$/.test(id) && id !== '*') {
    throw Errors.policy(`principal.id contains unsafe characters: ${id.slice(0, 64)}`);
  }
}

export function validateTenant(tenant: string): void {
  if (!tenant || tenant.length > 128) throw Errors.policy('principal.tenant is invalid');
  if (/[\u0000-\u001F\u007F'";\\]/.test(tenant)) throw Errors.policy('principal.tenant contains unsafe characters');
}

/** Delegation MUST attenuate; widening requires trusted authority flag. */
export function checkDelegation(parentTenant: string, childTenant: string, trustedWiden = false): void {
  if (parentTenant !== childTenant && !trustedWiden) {
    throw Errors.policy(`cross-tenant delegation denied without trusted authority (${parentTenant} -> ${childTenant})`);
  }
}
