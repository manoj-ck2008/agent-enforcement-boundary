import type { ActionState } from './types.js';
import { Errors } from './errors.js';

const LEGAL: Record<string, ActionState[]> = {
  RECEIVED: ['IDENTIFIED'],
  IDENTIFIED: ['NORMALIZED', 'INVALID'],
  NORMALIZED: ['AUTHORIZED', 'DENIED'],
  AUTHORIZED: ['TRANSFORMED', 'TRANSFORMATION_ERROR'],
  TRANSFORMED: ['EXECUTING', 'TRANSFORMATION_ERROR', 'EFFECT_COMMIT_ERROR'],
  EXECUTING: ['OBSERVED', 'EXECUTION_ERROR', 'TIMEOUT', 'UNKNOWN'],
  OBSERVED: ['FILTERED', 'RESPONSE_POLICY_ERROR', 'UNKNOWN'],
  FILTERED: ['COMMITTING', 'EFFECT_COMMIT_ERROR'],
  COMMITTING: ['COMMITTED', 'EFFECT_COMMIT_ERROR', 'RECOVERY_REQUIRED'],
  COMMITTED: ['RECEIPTED', 'RECEIPT_ERROR'],
};

export const TERMINAL = new Set<ActionState>([
  'RECEIPTED', 'DENIED', 'INVALID', 'POLICY_ERROR', 'TRANSFORMATION_ERROR',
  'EXECUTION_ERROR', 'RESPONSE_POLICY_ERROR', 'EFFECT_COMMIT_ERROR',
  'RECEIPT_ERROR', 'TIMEOUT', 'CANCELLED', 'RECOVERY_REQUIRED', 'UNKNOWN',
]);

/**
 * Persistence classification (ADR-0005):
 * - volatile: trace[], FlowSession taint (reconstructable from request + backend rows)
 * - durable: EffectLedger records (MUST survive worker restart for idempotency; v0.2 in-memory = VOLATILE, documented limitation)
 * - reconstructable: effective_sql, filtered rows (re-derivable from policy + capability + input)
 * - cryptographically authoritative: signed Receipt (verifiable offline via public key; expiry bounds replay window)
 */

export function assertTransition(from: ActionState, to: ActionState): void {
  if (TERMINAL.has(from)) throw Errors.state(`terminal state ${from} MUST NOT transition to ${to}`);
  const allowed = LEGAL[from] ?? [];
  if (!allowed.includes(to)) {
    // DENIED is reachable from NORMALIZED only; POLICY_ERROR from auth failures
    if (to === 'DENIED' && from === 'NORMALIZED') return;
    if (to === 'POLICY_ERROR' && (from === 'NORMALIZED' || from === 'IDENTIFIED')) return;
    // INVALID covers identity + normalization failures (F09/F10)
    if (to === 'INVALID' && (from === 'RECEIVED' || from === 'IDENTIFIED')) return;
    // F08: CANCELLED only from pre-commit states; never skips the I7 chain into commit.
    if (to === 'CANCELLED' && ['RECEIVED', 'IDENTIFIED', 'NORMALIZED', 'AUTHORIZED', 'TRANSFORMED', 'EXECUTING', 'OBSERVED', 'FILTERED', 'COMMITTING'].includes(from)) return;
    throw Errors.state(`illegal transition ${from} -> ${to}`);
  }
}

export function isTerminal(s: ActionState): boolean {
  return TERMINAL.has(s);
}
