import { z } from 'zod';
import { LaunchFailure, ServedSource } from './cli-diagnostics.ts';
import { canonicalDigest } from './digests.ts';
import { id, ModelIdentitySchema } from './scope.ts';
import { RawUsageSchema, UsageLedgerRecordSchema } from './usage.ts';

export { LaunchFailure, ServedSource, launchFailure, projectCliDiagnostic } from './cli-diagnostics.ts';

export const CliReceipt = z.strictObject({
  completedTurn: z.literal(true).optional(), preTurnRefusal: z.literal('auth').optional(),
  servedSource: ServedSource.nullable().optional(), failure: LaunchFailure.optional(),
  raw: RawUsageSchema, served: ModelIdentitySchema.nullable(), providerRequestId: id.nullable(),
}).refine(value => value.raw.source !== 'codex_turn_completed' || value.servedSource !== 'provider_reported', 'codex_model_not_reported');
export type CliReceipt = z.infer<typeof CliReceipt>;

// Historical rows reach plan review without passing through today's append validator.
export function providerVerifiedModel(evidence: unknown) {
  const record = CliReceipt.safeParse(evidence).data ?? UsageLedgerRecordSchema.safeParse(evidence).data;
  if (!record || ('kind' in record && (record.kind !== 'settlement' || record.outcome !== 'succeeded'
        || canonicalDigest(record.invocation.requested) !== canonicalDigest(record.served)))
      || record.servedSource !== 'provider_reported' || !record.served) return null;
  const sources = Array.isArray(record.raw) ? record.raw : [record.raw];
  if (sources.every(raw => raw.source === 'claude_result')) {
    return record.served.provider === 'claude' && record.served.family === 'claude' ? record.served : null;
  }
  if (record.served.provider === 'openrouter') {
    return record.providerRequestId !== null
      && sources.every(raw => raw.source === 'provider' && raw.eventId === record.providerRequestId) ? record.served : null;
  }
  return 'kind' in record && sources.every(raw => raw.source === 'provider') ? record.served : null;
}
