import assert from 'node:assert/strict';
import { mkdtemp, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { MockActivityEnvironment } from '@temporalio/testing';
import type { BrainTurnOutcome, BrainTurns } from '../../src/brain/activity.ts';
import { EvidenceFailure } from '../../src/context/collection.ts';
import { ContextCollector } from '../../src/context/collection.ts';
import type { Collected, ScopedEvidence } from '../../src/context/collection.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { DockerLauncher } from '../../src/launcher/docker.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { critiqueRequests } from '../../src/planning/critique.ts';
import type { PlanCritic } from '../../src/planning/critique.ts';
import { ConnectionBroker } from '../../src/persistence/postgres.ts';
import { Effects } from '../../src/persistence/effects.ts';
import type { PlanningClaimRef, TelegramPlanningAttempts } from '../../src/persistence/telegram-planning-claim.ts';
import type { ApiTurn } from '../../src/reasoning/api-turn.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { createReasoningActivity } from '../../src/reasoning/activity.ts';
import { createProductionReasoning } from '../../src/reasoning/root.ts';
import { modelIdentity, ROUTES } from '../../src/reasoning/routes.ts';
import type { Role } from '../../src/reasoning/routes.ts';
import { parseTurn, ReasoningStore } from '../../src/reasoning/store.ts';
import type { Checkpoint } from '../../src/reasoning/store.ts';
import { reasoningActivities } from '../../src/temporal/activities.ts';
import type { GoalOrder } from '../../src/temporal/store.ts';
import { authenticate, effectAuthority, epoch, gogo, hash, planAuthority, start } from '../contracts/fixtures.ts';
import { brainWorld, goal, runId, workflowId } from './activity-fixture.ts';

const commit = 'a'.repeat(40);
export const anchor = { ref: { goal: 'c'.repeat(64), lineage: runId }, cursor: { sequence: 1, token: 'b'.repeat(64) } };
const policy = { effectiveConfigDigest: hash, ownerEnabledCompact: false, infrastructure: false, securitySensitive: false,
  skillDigest: hash };
const requirements = { acceptance: [], contracts: [] };

function turnFor(role: Role, input: ScopedEvidence, critiqueRequestDigest?: string, planningClaim?: PlanningClaimRef) {
  const args = { role, snapshot: { repositoryId: 'repo-1', commit, files: [{ path: 'README.md', digest: input.ref.digest }] },
    input, evidence: [], grantEpoch: epoch, previous: null, ...(critiqueRequestDigest ? { critiqueRequestDigest } : {}),
    ...(planningClaim ? { planningClaim } : {}) };
  const bound = effectAuthority(planAuthority(), null).recordedIntent;
  const intent = { ...bound, approvedAction: { ...bound.approvedAction, argumentsDigest: canonicalDigest(args) } };
  const deliveryAttemptId = `${role}-attempt`;
  const attempt = { version: 1, path: intent.path, logicalActionId: intent.logicalActionId, deliveryAttemptId, sequence: 1, recordedAt: start };
  const { provider, family, model, ledger } = ROUTES[role];
  const invocation = { version: 1, invocationId: `${role}-invocation`, scope: gogo, costCenterId: 'gogo', brainId: null,
    issueId: '9', agentRole: role, phase: critiqueRequestDigest ? 'critique' : 'execute', traceId: 'trace-1', correlationId: 'trace-1',
    route: ledger, requested: { provider, family, model }, billingAccountId: 'host', reservedAt: start,
    work: { kind: 'execution', run: intent.path, deliveryAttemptId, fixRoundId: intent.fixRoundId } };
  return parseTurn({ args, intent, attempt, invocation });
}

// `production` builds the Activity through the src composition root, which writes the durable audit through this
// broker as `context` (the reasoning worker's own). Outcomes are captured only after their audit transaction commits.
export type Production = { broker: Pick<ConnectionBroker, 'run'>; context?: TenantContext; auditTimeoutMs?: number;
  foreignStoreEvidence?: () => never };

// Wraps the audit broker: an outcome counts as used by the turn only once its BrainRecord transaction committed.
function committed(broker: Pick<ConnectionBroker, 'run'>, outcomes: BrainTurnOutcome[]): ConnectionBroker {
  return { run: async (context, request, work, signal) => {
    let written: BrainTurnOutcome | undefined;
    const result = await broker.run(context, request, sql => work({ ...sql, query: async (statement, parameters) => {
      const rows = await sql.query(statement, parameters);
      if (statement.includes('INSERT INTO v2.brain_turn_records')) written = parameters?.[9] as BrainTurnOutcome;
      return rows;
    } }), signal);
    if (written) outcomes.push(written);
    return result;
  } } as Pick<ConnectionBroker, 'run'> as ConnectionBroker;
}

// The real reasoning Activity with a stub store: the Brain gate must run before
// assembly, budget reservation and any model launch.
// TGP-P1b options: `planningClaim` puts a 0114 receipt into the synthesis arguments and `planning` is the worker's
// attempt port; `reserve` lets the budget reservation succeed; `dispatch` replaces the effect dispatch (a real Effects
// needs PostgreSQL) and `apiTurn` the provider call, so the start/settle path of the Activity itself is observable.
export type PlanningHarness = {
  planningClaim?: PlanningClaimRef; planning?: Pick<TelegramPlanningAttempts, 'verify' | 'fence' | 'grantOf'>; reserve?: boolean;
  dispatch?: (invoke: Parameters<Effects['dispatch']>[4]) => Promise<'confirmed' | 'unknown'>;
  apiTurn?: ApiTurn; attemptStart?: 'started' | 'pending' | 'absent';
};

export async function harness(t: TestContext, role: Role,
  options: { critique?: boolean; stopAtAssembly?: boolean; text?: string; v1Reserved?: boolean; production?: Production }
    & PlanningHarness = {}) {
  const world = brainWorld(options.text);
  const outcomes: BrainTurnOutcome[] = [];
  const brain: BrainTurns = async (turn, signal) => {
    const outcome = await world.turns(turn, signal);
    outcomes.push(outcome);
    return outcome;
  };
  const { plan } = planAuthority();
  const request = critiqueRequests({ ...plan, pinnedModels: [...plan.pinnedModels, modelIdentity(ROUTES.challenger)] }, policy, requirements, [world.evidence], hash)[0];
  assert.ok(request);
  const turn = turnFor(role, world.evidence, options.critique ? canonicalDigest(request) : undefined, options.planningClaim);
  const item: Collected = { bytes: world.bytes, ref: world.evidence.ref, provenance: {
    ref: world.evidence.ref, ownershipRoot: gogo, brain: world.evidence.brain,
    origin: { kind: 'file', repositoryId: 'repo-1', installationId: 'install-1', sourceRevision: commit, locator: 'README.md' },
    collector: 'fixture', collectedAt: start, freshUntil: '2026-12-31T00:00:00Z', corpusRevision: 'fixture',
    brainAclRevision: hash, lineage: [], contentDigest: world.evidence.ref.digest } };
  const calls = { stages: [] as string[], reserve: 0, checkpoints: [] as Checkpoint[], notices: [] as string[], noticeProviders: [] as unknown[], apiTurn: 0,
    finish: 0, defer: 0, prepare: 0, effects: 0, planDigests: 0, recipients: 0, settle: 0, retryable: 0, observe: 0, dispatch: 0 };
  const methods = {
    load: () => Promise.resolve({ kind: 'ready' as const, turn, ownerTask: { objective: 'Read the frozen Brain evidence.' }, prePlan: true }),
    evidence: <T>(_path: unknown, _args: unknown, stage: string, signal: AbortSignal,
      consume: (items: readonly Collected[], signal: AbortSignal) => T | Promise<T>) => {
      calls.stages.push(stage);
      if (options.production?.foreignStoreEvidence) options.production.foreignStoreEvidence();
      if (stage === 'assembly' && options.stopAtAssembly) return Promise.reject(new EvidenceFailure('stale_evidence'));
      return Promise.resolve(consume([item], signal));
    },
    deliverNotice: () => Promise.resolve(false),
    confirmedCritique: () => Promise.resolve(null),
    reserve: () => { calls.reserve++; return Promise.resolve(options.reserve === true); },
    attemptStart: () => Promise.resolve(options.attemptStart ?? 'absent'),
    settle: () => { calls.settle++; return Promise.resolve(); },
    retryable: () => { calls.retryable++; return Promise.resolve(); },
    observe: () => { calls.observe++; return Promise.resolve(); },
    checkpoint: (record: Checkpoint) => {
      calls.checkpoints.push(record);
      return Promise.resolve({ evidenceId: `checkpoint-${calls.checkpoints.length}`, revision: 1, digest: hash });
    },
    notice: (_path: unknown, _sequence: unknown, _attempt: unknown, provider: unknown, code: string) => {
      calls.notices.push(code);
      calls.noticeProviders.push(provider);
      return Promise.resolve();
    },
    hasPreparation: () => Promise.resolve(true),
  };
  const context = options.production?.context ?? authenticate('worker');
  const collector = options.production?.foreignStoreEvidence ? brainWorld(options.text).collector : world.collector;
  const store = { context, collector, ...methods } as unknown as ReasoningStore;
  const fail = () => assert.fail('unexpected launch, effect or persistence path');
  const root = await realpath(await mkdtemp(join(tmpdir(), 'v2-brain-reasoning-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const slots = new ProviderSlots(':memory:');
  t.after(() => slots.close());
  const image = `sha256:${hash}`;
  const launcher = new DockerLauncher(fail, { image, egressImage: image, operatorHome: root, daemonId: 'fixture',
    egressPrefix: 'fixture', credentialState: join(root, 'credential-state') });
  t.mock.method(launcher, 'prepare', () => { calls.prepare++; return fail(); });
  type Review = PlanCritic['review'];
  const critic = {
    review: async (...[context, , , signal, selected]: Parameters<Review>) => {
      assert.equal(selected?.requestDigest, canonicalDigest(request));
      const result = await selected.dispatch.run(context, request, signal);
      assert.equal(result.kind, 'invalid_input');
      return result as Awaited<ReturnType<Review>>;
    },
  };
  const deps = {
    effectPolicy: { grant: fail, gate: { authorizeIn: fail, checkIn: fail, withAuthorizedIn: fail, requireAuthorizedOperation: fail } },
    slots, launcher, root, window: 'fixture',
    broker: new ConnectionBroker({ connect: fail, end: fail }, { head: fail }),
    // Effect dispatch, plan approval digests and handoff recipients are the paths a tool call or
    // approval would take. Each is counted and fails the turn if reached.
    resolveEffect: () => { calls.effects++; return fail(); },
    resolvePlanDigests: () => { calls.planDigests++; return fail(); },
    recipient: () => { calls.recipients++; return fail(); }, notify: fail,
    requirements: () => Promise.resolve(requirements),
    v1Permit: () => Promise.resolve(options.v1Reserved ? null : () => {}),
    apiTurn: ((...input: Parameters<ApiTurn>) => { calls.apiTurn++; return options.apiTurn ? options.apiTurn(...input) : fail(); }) as ApiTurn,
    ...(options.planning ? { planning: options.planning } : {}),
    critique: { critic: critic as unknown as PlanCritic, resolve: () => Promise.resolve({
      candidate: { plan: planAuthority().plan, canonicalBytes: '', digest: hash },
      authority: { live: planAuthority(), policy, requirements, evidence: [world.evidence], readAuthor: fail },
    }) },
  };
  const dispatch = options.dispatch;
  if (dispatch) {
    t.mock.method(Effects.prototype, 'dispatch', (...input: Parameters<Effects['dispatch']>) => {
      calls.dispatch++;
      assert.equal(input[5]?.recoveryShared, options.planningClaim !== undefined);
      return dispatch(input[4]);
    });
  }
  const production = options.production;
  const createRun = () => {
    if (!production) return createReasoningActivity({ ...deps, store, brain });
    const live = { ...deps, broker: committed(production.broker, outcomes), brainPorts: world.ports,
      brainOptions: { now: () => world.state.now },
      ...(production.auditTimeoutMs === undefined ? {} : { auditTimeoutMs: production.auditTimeoutMs }) };
    if (production.foreignStoreEvidence) {
      // Exercise the retired API on both revisions with the same caller and input.
      return createProductionReasoning({ ...live, store, collector: world.collector } as unknown as Parameters<typeof createProductionReasoning>[0]);
    }
    for (const name of Object.keys(methods) as (keyof typeof methods)[]) {
      t.mock.method(ReasoningStore.prototype, name, methods[name]);
    }
    t.mock.method(ContextCollector.prototype, 'use', world.collector.use.bind(world.collector));
    return createProductionReasoning({ ...live, context, encryption: new ArtifactEncryption(fail), keyId: 'fixture-key',
      commands: { recordReasoningNotice: fail }, artifactAccess: {
        recovery: { pool: { connect: fail, end: fail }, origin: fail },
        purposes: { read: 'reason-read', export: 'reason-export' }, receipt: fail,
        policy: { gate: { authorize: fail, authorizeIn: fail }, grant: fail },
      } });
  };
  const run = await createRun();
  const path = { scope: goal.scope, goalId: goal.goalId };
  const order = {
    candidate: () => Promise.resolve({ status: 'ready', path }),
    claim: () => Promise.resolve({ status: 'ready', path }),
    finish: () => { calls.finish++; return Promise.resolve('advanced'); },
    defer: () => { calls.defer++; return Promise.resolve('queued'); },
  } as unknown as GoalOrder;
  const activities = reasoningActivities(order, run);
  const { reason } = activities;
  const invoke = (info: { activityId?: string; attempt?: number } = {}) => new MockActivityEnvironment({
    workflowExecution: { workflowId, runId }, activityId: info.activityId ?? '1', attempt: info.attempt ?? 1,
  }).run(reason, anchor);
  return { world, calls, outcomes, invoke, request, activities };
}

