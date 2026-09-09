import type { Capability } from '../core/types.js';
import { isAttenuated } from '../core/capability.js';
import { Errors } from '../core/errors.js';

/** A2A adapter: delegation chain with attenuation enforcement. */
export function delegate(parent: Capability, child: Capability): Capability {
  if (!isAttenuated(child, parent)) {
    throw Errors.policy(`delegation denied: child authority exceeds parent (I3). parent=${parent.id} child=${child.id}`);
  }
  return { ...child, policy_version: parent.policy_version };
}
