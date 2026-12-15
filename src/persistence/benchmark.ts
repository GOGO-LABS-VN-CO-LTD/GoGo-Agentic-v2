import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, id, sameScope } from '../contracts/scope.ts';
import { UsageInvocationSchema, UsageLedgerRecordSchema } from '../contracts/usage.ts';
import type { UsageInvocation, UsageSettlement } from '../contracts/usage.ts';
import { defaultSelection, reasoningApiReserveMicros, type RouteSelection } from '../reasoning/routes.ts';
import type { ConnectionBroker, Sql } from './postgres.ts';
import { scopeKey } from './postgres.ts';
import { appendUsage } from './usage.ts';

const command = { purpose: 'command', action: 'read' } as const;
export const judgeReserveMicros = 250_000;

export function apiReserveMicros(invocation: UsageInvocation, bound?: RouteSelection): number | null {
  if (invocation.route !== 'api' || invocation.requested.provider !== 'openrouter') return null;
  if (invocation.phase === 'evaluate' && invocation.agentRole === 'benchmark-judge') return judgeReserveMicros;
  if ((invocation.phase === 'plan' || invocation.phase === 'execute')
      && (invocation.agentRole === 'investigator' || invocation.agentRole === 'synthesis')) {
    const route = bound ?? defaultSelection(invocation.agentRole);
    if (route.provider === 'openrouter' && invocation.requested.model === route.model && invocation.requested.family === route.family) {
      return reasoningApiReserveMicros(route);
    }
  }
  return null;
}

export async function reserveG3(sql: Sql, window: string, input: UsageInvocation, micros: number, bound?: RouteSelection): Promise<boolean> {
  const invocation = UsageInvocationSchema.parse(input);
  if ((invocation.route === 'api' && micros !== apiReserveMicros(invocation, bound))
      || (invocation.route !== 'api' && (!['codex_cli', 'claude_cli'].includes(invocation.route) || micros !== 0))) {
    return deny('invalid_g3_reservation_route');
  }
  await appendUsage(sql, { version: 1, kind: 'reservation', invocation,
    recordId: canonicalDigest({ invocation, kind: 'reservation' }), recordedAt: new Date().toISOString() });
  const reserved = await sql.query('SELECT v2.reserve_g3($1,$2,$3) AS allowed', [window, invocation.invocationId, micros]);
  if (reserved.rows[0]?.allowed !== true) return deny('g3_window_exhausted');
  return true;
}

export class BenchmarkLedger {
  constructor(private readonly broker: ConnectionBroker, private readonly context: TenantContext, private readonly window: string) {}

  async reserve(invocation: UsageInvocation) {
    if (!sameScope(this.context.principal.scope, invocation.scope)) return deny('benchmark_invocation_scope');
    try {
      return await this.broker.run(this.context, command, sql => reserveG3(sql, this.window, invocation, judgeReserveMicros));
    } catch (error) {
      if (error instanceof Error && error.message === 'g3_window_exhausted') return false;
      throw error;
    }
  }

  settle(settlement: UsageSettlement) {
    return this.broker.run(this.context, command, sql => appendUsage(sql, settlement));
  }

  readInvocation(invocationId: string) {
    return this.broker.run(this.context, { purpose: 'dispatch', action: 'read' }, async sql => {
      const row = (await sql.query(`SELECT u.body,latest.evidence_digest FROM v2.usage_ledger u
        JOIN v2.delivery_attempts a USING (scope_id,invocation_id)
        JOIN LATERAL (SELECT status,evidence_digest FROM v2.effect_receipts r
          WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)=
            (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id,a.attempt_id)
          ORDER BY r.sequence DESC LIMIT 1) latest ON latest.status='confirmed'
        WHERE (u.scope_id,u.invocation_id)=($1,$2) AND u.kind='settlement' AND a.started_at IS NOT NULL`,
      [scopeKey(this.context.principal.scope), id.parse(invocationId)])).rows[0];
      const settlement = UsageLedgerRecordSchema.safeParse(row?.body).data;
      return settlement?.kind === 'settlement' ? { settlement, receiptDigest: digest.parse(row?.evidence_digest) } : null;
    });
  }

  async claimHoldout(sealDigest: string, receipt: unknown) {
    const claimed = await this.broker.run(this.context, command, sql => sql.query(`INSERT INTO v2.benchmark_records
      (scope_id,seal_digest,stage,body) VALUES ($1,$2,'claimed',$3) ON CONFLICT DO NOTHING`,
    [scopeKey(this.context.principal.scope), digest.parse(sealDigest), receipt]));
    return claimed.rowCount === 1;
  }

  async saveHoldout(receipt: unknown) {
    const { runId, qualification } = z.object({ runId: z.uuid(), qualification: z.object({
      checkpoint: z.object({ sealDigest: digest }),
    }) }).parse(receipt);
    const saved = await this.broker.run(this.context, command, sql => sql.query(`INSERT INTO v2.benchmark_records
      (scope_id,seal_digest,stage,body)
      SELECT scope_id,seal_digest,'result',$4 FROM v2.benchmark_records
      WHERE scope_id=$1 AND seal_digest=$2 AND stage='claimed' AND body->>'runId'=$3`,
    [scopeKey(this.context.principal.scope), qualification.checkpoint.sealDigest, runId, receipt]));
    if (saved.rowCount !== 1) return deny('benchmark_record_claim_missing');
  }
}
