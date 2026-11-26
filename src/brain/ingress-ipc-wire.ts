import { z } from 'zod';
import { BrainSearchRequest } from './ingress.ts';
import { BrainIssuanceFailure } from './issuance-outcome.ts';
import { maxJwtBytes } from './broker-ipc-wire.ts';

export const openApiOpcode = 1;
export const searchOpcode = 2;
export const openApiRequestCap = 2_048;
export const searchRequestCap = 72 * 1_024;
export { ingressResponseCap } from './ingress.ts';
export const responsePrefixBytes = 3;
export const handleBytes = 32;
export const OpenApiRequest = z.strictObject({ origin: z.url().max(1_024) });
export const SearchRequest = z.strictObject({
  request: BrainSearchRequest,
  bearer: z.string().max(maxJwtBytes + 7).regex(/^Bearer [A-Za-z0-9_.-]+$/),
});

export function exactHttpsOrigin(value: string): boolean {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && url.origin === value;
  } catch {
    return false;
  }
}

const utf8 = new TextDecoder('utf-8', { fatal: true });
export function parseIpcJson(bytes: Uint8Array): unknown {
  try {
    return JSON.parse(utf8.decode(bytes));
  } catch {
    throw new BrainIssuanceFailure('denied');
  }
}
