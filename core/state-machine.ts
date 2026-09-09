import type { ActionState } from './types.js';
import { Errors } from './errors.js';

const LEGAL: Record<string, ActionState[]> = {
  RECEIVED: ['IDENTIFIED'],
  IDENTIFIED: ['NORMALIZED', 'INVALID'],
  NORMALIZED: ['AUTHORIZED', 'DENIED'],
  AUTHORIZED: ['TRANSFORMED'],
  TRANSFORMED: ['EXECUTING', 'TRANSFORMATION_ERROR'],
  EXECUTING: ['OBSERVED', 'EXECUTION_ERROR', 'TIMEOUT'],
  OBSERVED: ['FILTERED', 'RESPONSE_POLICY_ERROR'],
  FILTERED: ['COMMITTING', 'EFFECT_COMMIT_ERROR'],
  COMMITTING: ['COMMITTED', 'EFFECT_COMMIT_ERROR'],
  COMMITTED: ['RECEIPTED', 'RECEIPT_ERROR'],
};

export const TERMINAL = new Set<ActionState>([
  'RECEIPTED', 'DENIED', 'INVALID', 'POLICY_ERROR', 'TRANSFORMATION_ERROR',
  'EXECUTION_ERROR', 'RESPONSE_POLICY_ERROR', 'EFFECT_COMMIT_ERROR',
  'RECEIPT_ERROR', 'TIMEOUT', 'CANCELLED',
]);

export function assertTransition(from: ActionState, to: ActionState): void {
  if (TERMINAL.has(from)) throw Errors.state(`terminal state ${from} MUST NOT transition to ${to}`);
  const allowed = LEGAL[from] ?? [];
  if (!allowed.includes(to)) {
    // DENIED is reachable from NORMALIZED only; POLICY_ERROR from auth failures
    if (to === 'DENIED' && from === 'NORMALIZED') return;
    if (to === 'POLICY_ERROR' && (from === 'NORMALIZED' || from === 'IDENTIFIED')) return;
    if (to === 'CANCELLED') return;
    throw Errors.state(`illegal transition ${from} -> ${to}`);
  }
}

export function isTerminal(s: ActionState): boolean {
  return TERMINAL.has(s);
}
