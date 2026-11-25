// Only these filtered outcomes may cross the broker and ingress seams.
type IssuanceFailure = 'denied' | 'timeout' | 'unavailable';

export class BrainIssuanceFailure extends Error {
  constructor(readonly kind: IssuanceFailure, options?: ErrorOptions) {
    super(`brain_read_${kind}`, options);
  }
}

export function filterIssuanceFailure(error: unknown, deadline?: AbortSignal): BrainIssuanceFailure {
  if (error instanceof BrainIssuanceFailure) return new BrainIssuanceFailure(error.kind);
  const expired = deadline?.aborted || (typeof error === 'object' && error !== null
    && 'code' in error && error.code === 'BR001');
  return new BrainIssuanceFailure(expired ? 'timeout' : 'unavailable');
}
