import { z } from 'zod';
import { canonicalDigest } from '../../contracts/digests.ts';
import type { ExecutionRequest } from '../../contracts/execution.ts';
import { GrantRefSchema } from '../../contracts/expansion.ts';
import type { TenantContext } from '../../contracts/identity.ts';
import { deny, GoalPathSchema, id } from '../../contracts/scope.ts';
import type { GoalPath, ModelIdentity } from '../../contracts/scope.ts';
import { normalizeCliUsage, UsageLedgerRecordSchema } from '../../contracts/usage.ts';
import type { UsageInvocation, UsageUnit } from '../../contracts/usage.ts';
import type { PolicyGate, PrincipalBroker } from '../../persistence/policy.ts';
import { scopeKey } from '../../persistence/postgres.ts';
import type { Sql } from '../../persistence/postgres.ts';
import { checkDelegatedUsage, isDelegatedLeaf } from '../../persistence/delegation.ts';
import { appendUsage } from '../../persistence/usage.ts';
import type { InventoryRecord } from './inventory.ts';

export const BuilderUsageBindingSchema = z.strictObject({
  path: GoalPathSchema, billingAccountId: id, costCenterId: id, grant: GrantRefSchema,
});

export function builderUsageResource(path: GoalPath, billingAccountId: string, costCenterId: string) {
  return { kind: 'usage' as const, scope: path.scope, resourceId: canonicalDigest({ path, billingAccountId, costCenterId }) };
}

type BuilderUsageBinding = z.infer<typeof BuilderUsageBindingSchema>;

export function builderUsage(principals: Pick<PrincipalBroker<never>, 'transactions'>, gate: PolicyGate, context: TenantContext,
  request: ExecutionRequest, requested: ModelIdentity, binding: BuilderUsageBinding | undefined) {
  const { path: run, invocationId, attemptId } = request;
  const path = { scope: run.scope, goalId: run.goalId };
  const keys = [scopeKey(path.scope), invocationId];
  const recordId = (kind: 'reservation' | 'settlement') => canonicalDigest({ scope: path.scope, invocationId, kind });
  // The usage contract has no lease field. Bind the exact execution request through the correlation ID.
  const correlationId = canonicalDigest({ request, requested });
  const invocationFor = ({ billingAccountId, costCenterId }: BuilderUsageBinding, reservedAt: string): UsageInvocation => ({
    version: 1, invocationId, scope: path.scope, billingAccountId, costCenterId, reservedAt, brainId: null, issueId: null,
    traceId: attemptId, correlationId, requested, phase: 'execute', agentRole: 'builder', route: 'codex_cli',
    work: { kind: 'execution', run, deliveryAttemptId: attemptId, fixRoundId: null },
  });
  const runMetering = async (kind: 'reservation' | 'settlement',
    work: (invocation: UsageInvocation | undefined, sql: Sql, account: BuilderUsageBinding) => Promise<void>,
  ) => {
    if (!binding || canonicalDigest(binding.path) !== canonicalDigest(path)) return deny('builder_usage_binding_required');
    const { billingAccountId, costCenterId, grant } = binding;
    await principals.transactions.run(context, { purpose: 'metering', action: 'read' }, async sql => {
      await sql.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 411))', [canonicalDigest(keys)]);
      const { rows } = await sql.query(`SELECT body FROM v2.usage_ledger
        WHERE scope_id=$1 AND invocation_id=$2 AND kind IN ('reservation', 'settlement')`, keys);
      const records = rows.map(row => UsageLedgerRecordSchema.parse(row.body));
      const prior = records.find(row => row.kind === 'reservation');
      // A refused launch or a legacy attempt can stop without ever acquiring metering authority.
      if (kind === 'settlement' && !prior) return;
      // #246: a delegated leaf is valid only for the claim, lease epoch, approval and window it was issued for.
      // The stock grant check cannot see those, so this request is checked against the leaf's binding first.
      if (isDelegatedLeaf(grant.grantId)) await checkDelegatedUsage(sql, grant.grantId, request, kind);
      const policyRequest = { version: 1, operation: 'usage.append', purpose: 'metering',
        resource: builderUsageResource(path, billingAccountId, costCenterId), grant, correlationId: recordId(kind) };
      const receiptBinding = { kind: 'invocation', invocationId } as const;
      if (records.some(row => row.kind === kind)) {
        await gate.checkIn(sql, context, policyRequest, receiptBinding);
      } else {
        await gate.authorizeIn(sql, context, policyRequest, receiptBinding);
      }
      if (prior && (prior.recordId !== recordId('reservation')
          || prior.recordedAt !== prior.invocation.reservedAt
          || canonicalDigest(prior.invocation) !== canonicalDigest(invocationFor(binding, prior.recordedAt)))) {
        return deny('builder_usage_reservation_mismatch');
      }
      await work(prior?.invocation, sql, binding);
    });
  };

  return {
    reserve: () => runMetering('reservation', async (stored, sql, account) => {
      const invocation = stored ?? invocationFor(account, new Date().toISOString());
      await appendUsage(sql, { version: 1, kind: 'reservation', invocation, recordId: recordId('reservation'),
        recordedAt: invocation.reservedAt }, path);
    }),
    settle: async (record: InventoryRecord | undefined) => {
      const stop = record?.stop;
      if (!binding || record?.phase !== 'released' || !stop || stop.outcome === 'stop_unconfirmed') return;
      if (record.invocationId !== invocationId) return deny('builder_usage_receipt_mismatch');
      await runMetering('settlement', async (invocation, sql) => {
        if (!invocation) return;
        const evidence = record.exitObserved?.usage;
        const raw = evidence ?? { source: 'unavailable' as const,
          reason: stop.outcome === 'never_started' || stop.requestedSignal !== 'none'
            ? 'pending_reconciliation' as const : 'lost_response' as const };
        if (raw.source === 'codex_turn_completed' && raw.eventId !== invocationId) return deny('builder_usage_receipt_mismatch');
        const complete = raw.source === 'codex_turn_completed' && raw.usage.input_tokens !== undefined
          && raw.usage.output_tokens !== undefined;
        const reason = raw.source === 'unavailable' ? raw.reason : 'not_reported';
        const unknown: UsageUnit = { status: 'unknown', reason };
        await appendUsage(sql, { version: 1, kind: 'settlement', invocation, recordId: recordId('settlement'),
          recordedAt: stop.recordedAt, raw: [raw], served: null, servedSource: null, providerRequestId: null,
          outcome: complete && stop.outcome === 'verified_stopped'
            ? stop.observation.exitCode === 0 ? 'succeeded' : 'failed' : 'lost_response',
          units: raw.source === 'unavailable' ? {
            inputTokens: unknown, outputTokens: unknown, cacheReadTokens: unknown, cacheWriteTokens: unknown,
            reasoningTokens: unknown, cliMilliseconds: unknown, inputAccounting: 'unknown', outputAccounting: 'unknown',
          } : normalizeCliUsage([raw]),
          cost: complete ? { kind: 'cli_without_bill' } : { kind: 'unknown', reason },
        }, path);
      });
    },
  };
}
