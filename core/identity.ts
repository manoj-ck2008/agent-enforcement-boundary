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
  if (!p.id) throw Errors.policy('principal.id is required');
  if (p.type === 'agent') {
    return { agent: p.id, tenant: p.tenant ?? 'default', region: p.region, delegation_chain: p.delegated_from ?? [] };
  }
  if (p.type === 'human') {
    return { human: p.id, agent: p.id, tenant: p.tenant ?? 'default', delegation_chain: [] };
  }
  return { agent: p.id, service: p.type === 'service' ? p.id : undefined, tool: p.type === 'tool' ? p.id : undefined, tenant: p.tenant ?? 'default', delegation_chain: p.delegated_from ?? [] };
}

/** Delegation MUST attenuate; widening requires trusted authority flag. */
export function checkDelegation(parentTenant: string, childTenant: string, trustedWiden = false): void {
  if (parentTenant !== childTenant && !trustedWiden) {
    throw Errors.policy(`cross-tenant delegation denied without trusted authority (${parentTenant} -> ${childTenant})`);
  }
}
