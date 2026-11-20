import { z } from 'zod';
import { ModelIdentitySchema } from './scope.ts';

export const ServedSource = z.enum(['attested_requested', 'provider_reported']);
// A receipt's legacy served field names the attested pin when its source is attested_requested.
const reportedIdentity = z.object({ servedSource: z.literal('provider_reported'), served: ModelIdentitySchema });
export function providerVerifiedModel(evidence: unknown) {
  return reportedIdentity.safeParse(evidence).data?.served ?? null;
}

const failureClass = z.enum(['auth', 'egress', 'timeout', 'cli_error', 'identity_unverified']);
const safeTail = z.enum(['', '[redacted]', 'authentication rejected', 'connection failed', 'timed out', 'model rerouted', 'model unavailable']);
export const LaunchFailure = z.strictObject({
  class: failureClass, exitCode: z.int().min(0).max(255).nullable(), stderrTail: safeTail,
});
export type LaunchFailure = z.infer<typeof LaunchFailure>;

// Emit only fixed phrases. Even ordinary-looking paths and error messages can contain prompt text.
export function projectCliDiagnostic(text: string): LaunchFailure['stderrTail'] {
  if (!text.trim()) return '';
  if (/rerout|fall\s?back|model mismatch|different model|model switch/i.test(text)) return 'model rerouted';
  if (/model_not_found|model.{0,96}(?:not (?:found|supported|available)|does not exist)/i.test(text)) return 'model unavailable';
  if (/unauthori[sz]ed|authentication|invalid[_ ](?:api[_ ]key|token)|\b40[13]\b/i.test(text)) return 'authentication rejected';
  if (/timed?\s*out|deadline exceeded/i.test(text)) return 'timed out';
  if (/\b(?:DNS|TLS|proxy|ENOTFOUND|ECONNRESET|ECONNREFUSED)\b|connection (?:refused|failed)/i.test(text)) return 'connection failed';
  return '[redacted]';
}

export function launchFailure(exitCode: number | null, stderr = '', override?: LaunchFailure['class']): LaunchFailure {
  const classes = {
    'model rerouted': 'identity_unverified', 'model unavailable': 'identity_unverified', 'authentication rejected': 'auth', 'timed out': 'timeout',
    'connection failed': 'egress', '[redacted]': 'cli_error', '': 'cli_error',
  } as const;
  return { exitCode, class: override ?? (exitCode === 124 ? 'timeout' : classes[projectCliDiagnostic(stderr)]),
    stderrTail: projectCliDiagnostic(Buffer.from(stderr).subarray(-2048).toString('utf8')) };
}
