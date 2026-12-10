import assert from 'node:assert/strict';
import type { CritiqueDispatch } from '../../src/planning/critique.ts';
import { canonicalDigest, planBytes, planDigest } from '../../src/contracts/digests.ts';
import type { ContextRequirements } from '../../src/context/assessment.ts';
import type { PlanVersion } from '../../src/contracts/domain.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { ModelIdentity } from '../../src/contracts/scope.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { coverage, critiqueEntryKey, slotsFor } from '../../src/planning/critique-ledger.ts';
import type { CritiqueEntry } from '../../src/planning/critique-ledger.ts';
import { ROUTES } from '../../src/reasoning/routes.ts';
import type { UsageSettlement, UsageUnit } from '../../src/contracts/usage.ts';
import type { CliReceipt } from '../../src/contracts/cli.ts';
import type { PlanReviewAuthority } from '../../src/planning/critique-ledger.ts';
import type { PlanPath } from '../../src/contracts/scope.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import { reserveG3 } from '../../src/persistence/benchmark.ts';
import { appendUsage } from '../../src/persistence/usage.ts';
import { settlement } from '../../src/reasoning/receipt.ts';
import { reviewer } from '../contracts/fixtures.ts';

const { provider, model, family } = ROUTES.challenger;
export const challenger = { provider, model, family };
type Request = Parameters<CritiqueDispatch['run']>[1];

export const clearCritique = (request: Request) => ({
  reviews: request.review.map(({ discipline }) => ({
    discipline, verdict: 'clear', citations: [request.evidence[0]!.ref], objections: [],
  })),
});

export function confirmedCritique(request: Request, output: unknown = clearCritique(request), served: ModelIdentity = challenger) {
  const usage = critiqueUsage(served, request.turnId);
  return {
    kind: 'confirmed' as const, output,
    receipt: {
      requestDigest: canonicalDigest(request), outputDigest: canonicalDigest(output), sessionId: `session-${request.turnId}`, invocationId: `invocation-${request.turnId}`,
      receipt: { evidenceId: request.turnId, digest: canonicalDigest(output), revision: 1 },
      usage,
    },
  };
}

const unknown: UsageUnit = { status: 'unknown', reason: 'not_reported' };
const observedAt = '2026-01-02T00:00:00Z';
function critiqueUsage(served: ModelIdentity, eventId: string): CliReceipt {
  return { raw: served.provider === 'claude' ? { source: 'claude_result', eventId, usage: {} }
    : { source: 'codex_turn_completed', eventId, usage: {} }, served,
  servedSource: served.provider === 'claude' ? 'provider_reported' : 'attested_requested', providerRequestId: null };
}
export function fixtureAuthor(plan: PlanVersion): { planDigest: string; usage: UsageSettlement } {
  const binding = planDigest(plan);
  const { servedModel } = plan.planning.author;
  return { planDigest: binding, usage: {
    version: 1, kind: 'settlement', outcome: 'succeeded', served: servedModel, servedSource: 'provider_reported',
    providerRequestId: null, recordId: binding, recordedAt: observedAt,
    invocation: { version: 1, invocationId: binding, scope: plan.path.scope, costCenterId: 'fixture', brainId: null,
      work: { kind: 'planning', planningWorkId: binding, goalId: plan.path.goalId }, issueId: '9',
      agentRole: 'planner', phase: 'plan', traceId: binding, correlationId: binding, requested: servedModel,
      route: 'api', billingAccountId: 'fake-account', reservedAt: observedAt },
    raw: [{ source: 'provider', eventId: binding, sourceVersion: 'fixture', usage: {} }],
    units: { inputTokens: unknown, outputTokens: unknown, cacheReadTokens: unknown, cacheWriteTokens: unknown,
      reasoningTokens: unknown, cliMilliseconds: unknown, inputAccounting: 'unknown', outputAccounting: 'unknown' },
    cost: { kind: 'unknown', reason: 'not_reported' },
  } };
}

export const fixtureReviewFor = (plan: PlanVersion): PlanReviewAuthority => ({
  requirements: { acceptance: [], contracts: [] }, ownerQuestions: plan.planning.ownerQuestions,
  readEvidence: () => Promise.resolve({ manifestDigest: canonicalDigest(plan.planning.provenance), acceptance: [], contracts: [] }),
});

const registered = new Map<string, PlanReviewAuthority>();
export const fixtureReview = (path: PlanPath) => registered.get(canonicalDigest(path));

export function independentCritique(plan: PlanVersion, requirements: ContextRequirements = { acceptance: [], contracts: [] }): CritiqueEntry[] {
  const { author, parent, provenance } = plan.planning;
  const servedModel = plan.pinnedModels.find(pin => pin.provider === 'claude' && pin.family !== author.servedModel.family);
  const [skillDigest] = plan.skillDigests;
  const [citation] = plan.evidence;
  assert.ok(servedModel && skillDigest && citation && provenance.length > 0);
  const profile = 'standard';
  const planHash = planDigest(plan);
  const manifestDigest = canonicalDigest(provenance);
  const freshUntil = new Date(Math.min(...provenance.map(item => Date.parse(item.freshUntil)))).toISOString();
  return [
    { kind: 'schedule', evidence: provenance.map(item => ({ scope: plan.path.scope, brain: 'fixture', ref: item.ref })),
      authorUsage: fixtureAuthor(plan).usage, profile, planRevision: plan.revision, parent, manifestDigest, freshUntil, skillDigest,
      requirementsDigest: canonicalDigest(requirements) },
    ...slotsFor(profile).map((slot): CritiqueEntry => {
      const disciplines = coverage(slot);
      const turn = canonicalDigest({ planHash, slot });
      const output = { reviews: disciplines.map(discipline => ({ discipline, verdict: 'clear', citations: [citation], objections: [] })) };
      return { kind: 'verdict', slot, requestDigest: turn, usage: critiqueUsage(servedModel, turn), sessionId: turn, invocationId: turn, evidenceDigest: manifestDigest,
        receipt: { evidenceId: turn, revision: 1, digest: canonicalDigest(output) },
        critique: { version: 1, path: plan.path, planDigest: planHash, reviewer, servedModel, disciplines, findings: [] },
        citations: [citation], objections: [] };
    }),
  ];
}

// Unrelated G1/G2 tests start from a provisioned planning checkpoint.
export async function seedPlanCritique(admin: ConnectionPool, _context: TenantContext, plan: PlanVersion, requirements?: ContextRequirements) {
  const keys = [scopeKey(plan.path.scope), plan.path.goalId, plan.path.planId, planDigest(plan)];
  registered.set(canonicalDigest(plan.path), fixtureReviewFor(plan));
  // Seeded as the bootstrap superuser: 0024 removed every direct write path to the critique tables.
  await withConnection(admin, client => transaction(client, async sql => {
    await sql.query(`INSERT INTO v2.plan_critique_drafts (scope_id,goal_id,plan_id,plan_digest,body,canonical_bytes)
      VALUES ($1,$2,$3,$4,$5,$6)`, [...keys, plan, planBytes(plan)]);
    for (const entry of independentCritique(plan, requirements)) {
      await sql.query(`INSERT INTO v2.plan_critique_entries (scope_id,goal_id,plan_id,plan_digest,entry_id,body,attested)
        VALUES ($1,$2,$3,$4,$5,$6,true)`, [...keys, critiqueEntryKey(entry), entry]);
    }
  }));
}

export async function materialCritique(run: <T>(work: (sql: Sql) => Promise<T>) => Promise<T>, window: string, request: Request) {
  const { path } = request.plan;
  const invocationId = canonicalDigest({ path, turnId: request.turnId, phase: 'critique' });
  const invocation = { ...fixtureAuthor(request.plan).usage.invocation, invocationId,
    work: { kind: 'planning', planningWorkId: path.planId, goalId: path.goalId },
    agentRole: 'challenger', phase: 'critique', traceId: invocationId, correlationId: invocationId,
    requested: challenger, route: ROUTES.challenger.ledger, reservedAt: new Date().toISOString() } as const;
  await run(sql => reserveG3(sql, window, invocation, 0));
  const result = confirmedCritique(request);
  await run(sql => appendUsage(sql, settlement(invocation, result.receipt.usage, true), path));
  return { ...result, receipt: { ...result.receipt, invocationId } };
}
