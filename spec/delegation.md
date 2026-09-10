# Delegation (normative)

Version: 0.4.0. `delegate(parent, child, { parentTenant, childTenant, trustedWiden })`.

## Rules (I3 + confused-deputy defense)

1. Attenuation: child ⊆ parent on fields, max_rows, classification, destinations, purpose, temporal window, resource, operation, scope, rate. Any widening ⇒ deny.
2. Unbounded child vs bounded parent (temporal or otherwise) is WIDENING ⇒ deny.
3. Tenants are MANDATORY: omitting `parentTenant`/`childTenant` ⇒ deny (no implicit same-tenant). Cross-tenant ⇒ deny unless `trustedWiden` from an explicit authority.
4. Parent MUST be temporally valid at delegation time; expiry ⇒ deny.
5. Lineage: `delegated_from` chains MUST be preserved for every principal type (human included); dropping lineage ⇒ deny downstream.
6. Child inherits `policy_version` from parent (no version smuggling). Receipt linkage for delegated effects is P1.
