export class BoundaryError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}
export const Errors = {
  auth: (m: string) => new BoundaryError('AuthorizationDenied', m),
  capability: (m: string) => new BoundaryError('CapabilityError', m),
  policy: (m: string) => new BoundaryError('PolicyError', m),
  transform: (m: string) => new BoundaryError('TransformationError', m),
  resource: (m: string) => new BoundaryError('ResourceError', m),
  dataPolicy: (m: string) => new BoundaryError('DataPolicyError', m),
  effect: (m: string) => new BoundaryError('EffectError', m),
  receipt: (m: string) => new BoundaryError('ReceiptError', m),
  state: (m: string) => new BoundaryError('StateTransitionError', m),
  config: (m: string) => new BoundaryError('ConfigurationError', m),
};
