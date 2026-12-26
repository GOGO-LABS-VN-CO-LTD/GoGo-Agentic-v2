import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { z } from 'zod';
import type { ContextCollector } from '../../src/context/collection.ts';
import { fileCliJournal } from '../../deploy/g5/host/g5-cli-supervisor.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { productionCriticRoute } from '../../src/entry/production-planning.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import type { ArtifactDecryptor } from '../../src/persistence/brain.ts';
import { Commands } from '../../src/persistence/commands.ts';
import { PolicyGate } from '../../src/persistence/policy.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { claimedCommandAuthority } from '../../src/persistence/telegram-planning-authority.ts';
import { claimTelegramPlanning } from '../../src/persistence/telegram-planning-claim.ts';
import { ClaimedPlanningStore, CLAIMED_SYNTHESIS_LEASE_MS, startClaimedPlanningTurn } from '../../src/persistence/telegram-planning-start.ts';
import { ClaimedCliDispatch, ClaimedReceiptVerifier } from '../../src/persistence/telegram-planning-trusted.ts';
import { buildClaimedTurn, criticSlot, TelegramPlanningTurns } from '../../src/persistence/telegram-planning-turns.ts';
import type { ClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';
import { PlanCritic } from '../../src/planning/critique.ts';
import { PostgresCritiqueLedger } from '../../src/planning/critique-ledger.ts';
import { claimedResolverReader } from '../../src/reasoning/claimed-assembly.ts';
import { claimedCritiqueDispatch, claimedPublishCommand, publishClaimedCandidate } from '../../src/reasoning/claimed-critique.ts';
import { runClaimedCritique } from '../../src/reasoning/claimed-planning.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { fixtureBroker } from './pg-fixture.ts';
import { assembleClaimedAttempt, claimedAttemptPorts, settleClaimedSynthesis, snapshotOnly } from './fixtures/claimed-attempt.ts';
import type { ClaimedAttempt } from './fixtures/claimed-attempt.ts';
import { telegramProductionLaneFixture, telegramText } from './fixtures/telegram-lane.ts';
import { commissionTelegramPlanning, projectGoalCreate } from './fixtures/telegram-planning-lane.ts';
import { prepareClaimedSynthesis } from './telegram-planning-start.ts';
import { telegramSnapshotTestKey } from './telegram-planning-turns.ts';

// TGP-P1b I3b (#574, tgp1b-i3a-decisions.md rulings 3 and 5) on its own database, commissioned at the fixture default cap
// (one planner turn): a fresh claimed attempt end to end on real roles. Synthesis through the real provider adapter;
// candidate and the exact critique requests from durable inputs; the four dependencies-profile critic slots as claimed
// Claude CLI turns through the real launcher supervisor and claimedCritiqueDispatch; PlanCritic attesting each verdict
// through PostgresCritiqueLedger; bind at candidate.revision - 1; publish through the worker's Commands with
// claimedCommandAuthority; an ACK-loss resubmission; a row-5 restart after a blocked slot with durable zero-effect counts.
// Test qualification: the attesting writer is the fixture `runtime_admin` login (fixtureBroker, assumeAppRole). It proves
// the flow, not the production critique-writer login of the claimed worker (an I6 composition item).
export async function telegramPublishCase(t: TestContext, { admin, app, runtimeAdmin, journal, owner }: {
  admin: ConnectionPool; app: ConnectionPool; runtimeAdmin: ConnectionPool; journal: DenialAuthority; owner: TenantContext }) {
  const began = performance.now();
  const signal = new AbortController().signal;
  const lane = await telegramProductionLaneFixture(admin, app, journal, owner, 'pg-publish');
  lane.temporal.down = false;
  await lane.run([telegramText(1, '/goal-new@ProjectBot Thêm validation cho input', 601)]);
  const goal = lane.goal(601);
  const commission = await commissionTelegramPlanning(admin, app, journal, owner, lane.route);
  const { binding, workerBroker, worker } = commission;
  const claimed = await claimTelegramPlanning(workerBroker.transactions, worker, await projectGoalCreate(admin, goal), binding);
  assert.equal(claimed.kind, 'claimed');
  if (claimed.kind !== 'claimed') throw new Error('unreachable');
  const { receipt } = claimed;
  const claims = claimed.manifest.claims;
  const claimRef = { attemptId: receipt.attemptId, planId: receipt.planId, grantId: receipt.grant.grantId, grantSetDigest: receipt.grantSetDigest };
  const snapshots = new ArtifactEncryption(() => Promise.resolve(telegramSnapshotTestKey));
  const intake = lane.intakeCommission;
  const decrypt: ArtifactDecryptor = (keyId, ciphertext, sealed) => keyId === intake.keyId
    ? intake.encryption.open(keyId, ciphertext, sealed) : snapshots.open(keyId, ciphertext, sealed);
  const prepared = await prepareClaimedSynthesis({ admin, claims, worker, workerBroker, binding, decrypt }, { goal, receipt, claimRef });
  const attempt: ClaimedAttempt = { admin, workerBroker, worker, binding, claims, goal, receipt, claimRef, decrypt, ...prepared };
  const { planning, policy } = claimedAttemptPorts(attempt);
  const scope = scopeKey(goal.scope);
  const environmentId = binding.environmentId;
  const one = async (statement: string, values: unknown[] = []) => withConnection(admin, async sql => (await sql.query(statement, values)).rows[0]);

  // Synthesis, then the candidate and its four requests; the handoff seals them.
  const { store: synthesis } = await settleClaimedSynthesis(attempt);
  const first = await assembleClaimedAttempt(attempt, synthesis);
  assert.deepEqual(first.requests.map(request => [request.profile, request.slot]),
    ['ba', 'architecture', 'qa', 'security'].map(slot => ['dependencies', slot]));
  const turns = new TelegramPlanningTurns(workerBroker.transactions, worker, () => binding);
  const handoff = await turns.handoff(claimRef, first.candidate.plan, first.requestDigests);
  assert.deepEqual(handoff, { kind: 'recorded', candidateRevision: first.candidate.plan.revision, candidateDigest: first.candidate.digest });
  const facts = await turns.facts(claimRef);
  assert.ok(facts);

  // The launcher supervisor with its exit records on disk; the Claude CLI is a fake that answers each request's own review
  // disciplines with a clear verdict citing the first supplied evidence ref, on the bound session and the pinned model.
  const directory = mkdtempSync(join(tmpdir(), 'tgp-publish-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const cliJournal = await fileCliJournal(join(directory, 'exits'));
  const criticTurn = (requestDigest: string) => buildClaimedTurn({ receipt, claims, facts, slot: criticSlot(requestDigest), requestDigest,
    route: productionCriticRoute });
  const served = criticTurn(first.requestDigests[0]!).invocation.requested;
  const sessions: string[] = [];
  const Prompt = z.object({ review: z.array(z.object({ discipline: z.string() })), evidence: z.array(z.object({ ref: z.unknown() })) });
  const supervisor = new ClaimedCliDispatch(admin, environmentId, criticTurn(first.requestDigests[0]!).tool.manifestId,
    ({ sessionId, prompt }) => {
      sessions.push(sessionId);
      const asked = Prompt.parse(JSON.parse(prompt));
      return Promise.resolve({ receipt: { raw: { source: 'claude_result' as const, eventId: sessionId, usage: { input_tokens: 4, output_tokens: 2 } },
        served, servedSource: 'provider_reported' as const, providerRequestId: null, completedTurn: true as const },
      output: { reviews: asked.review.map(({ discipline }) => ({ discipline, verdict: 'clear', citations: [asked.evidence[0]!.ref], objections: [] })) } });
    }, cliJournal);
  const observationKey = randomBytes(32);
  const criticStore = (turn: ClaimedTurn) => new ClaimedPlanningStore(workerBroker.transactions, worker, turn,
    new ArtifactEncryption(() => Promise.resolve(observationKey)), 'claimed-observation-key',
    new ClaimedReceiptVerifier(admin, environmentId, () => Promise.resolve({ kind: 'missing' })));
  const ledger = new PostgresCritiqueLedger(workerBroker.transactions, fixtureBroker(runtimeAdmin, journal, true));
  // A fresh worker composition each time (a restart): dispatch, critic and Commands built from durable state only.
  const compose = (sealed: readonly string[], challenger: Pick<ContextCollector, 'use'>,
    beforePrepare: (turn: ClaimedTurn) => Promise<void> = () => Promise.resolve()) => {
    const dispatch = claimedCritiqueDispatch({ worker, sealed, reader: challenger, turn: criticTurn,
      prepare: async (turn, stop) => { await beforePrepare(turn); return turns.prepare(turn, stop); },
      critique: (turn, prompt, stop) => runClaimedCritique({ broker: workerBroker.transactions, policy, context: worker, planning, turn,
        turnDigest: canonicalDigest(turn), route: productionCriticRoute, leaseMs: CLAIMED_SYNTHESIS_LEASE_MS, signal: stop },
      { start: startClaimedPlanningTurn, store: criticStore(turn), dispatch: (bound, leaseId, text) => supervisor.dispatch(bound, leaseId, text) }, prompt),
      queueAndNotify: () => assert.fail('a claimed critic slot is never queued here') });
    const critic = new PlanCritic(ledger, challenger, dispatch, () => Promise.reject(new Error('finding_closure_unused')));
    return { dispatch, critic };
  };
  const criticInvocations = first.requestDigests.map(requestDigest => criticTurn(requestDigest).invocation.invocationId);
  const effects = async () => z.object({ starts: z.int(), sessions: z.int(), verdicts: z.int(), plans: z.int(), inbox: z.int(),
    handoffs: z.int(), bound: z.string().nullable() }).parse(await one(`SELECT
      (SELECT count(*)::int FROM v2.telegram_planning_starts WHERE scope_id = $1 AND invocation_id = ANY($2)) AS starts,
      (SELECT count(*)::int FROM v2.telegram_planning_cli_sessions WHERE scope_id = $1 AND invocation_id = ANY($2)) AS sessions,
      (SELECT count(*)::int FROM v2.plan_critique_entries WHERE scope_id = $1 AND goal_id = $3 AND attested AND body->>'kind' = 'verdict') AS verdicts,
      (SELECT count(*)::int FROM v2.plan_versions WHERE scope_id = $1 AND goal_id = $3) AS plans,
      (SELECT count(*)::int FROM v2.inbox WHERE scope_id = $1 AND goal_id = $3 AND command_id = $4) AS inbox,
      (SELECT count(*)::int FROM v2.telegram_planning_handoffs WHERE scope_id = $1 AND attempt_id = $5) AS handoffs,
      (SELECT command_id FROM v2.telegram_planning_handoffs WHERE scope_id = $1 AND attempt_id = $5) AS bound`,
  [scope, criticInvocations, goal.goalId, claimedPublishCommand(claimRef, first.candidate).command.commandId, claimRef.attemptId]));

  // Row 5, slot after blocked: the first slot runs and is attested; the attempt's export grant then expires before the
  // second slot's prepare, which parks. Nothing further starts, no CLI session, no publish.
  const exportGrant = await planning.grantOf({ attemptId: receipt.attemptId }, 'caller_evidence_export');
  assert.ok(exportGrant?.expiresAt);
  const setExportExpiry = (expression: string) => withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL session_replication_role = replica');
    for (const table of ['grants', 'telegram_planning_attempt_grants']) {
      await sql.query(`UPDATE v2.${table} SET expires_at = ${expression} WHERE scope_id = $1 AND grant_id = $2`, [scope, exportGrant.grantId]);
    }
  }));
  const blockSecond = (turn: ClaimedTurn) => turn.requestDigest === first.requestDigests[1] ? setExportExpiry("issued_at + interval '1 millisecond'")
    : Promise.resolve();
  const blocked = compose(first.requestDigests, first.challenger, blockSecond);
  await assert.rejects(blocked.critic.review(worker, first.candidate, first.critique, signal),
    (error: unknown) => error instanceof Error && error.message === 'claimed_critique_grant_expired');
  const afterBlock = { starts: 1, sessions: 1, verdicts: 1, plans: 0, inbox: 0, handoffs: 1, bound: null };
  assert.deepEqual(await effects(), afterBlock);
  // A restart while still blocked: zero additional provider starts, CLI sessions or publishes, later slots included.
  await assert.rejects(compose(first.requestDigests, first.challenger).critic.review(worker, first.candidate, first.critique, signal));
  assert.deepEqual(await effects(), afterBlock);
  assert.equal(sessions.length, 1);
  // The bind refuses while slots are unattested; nothing is bound.
  const publishPorts = (commands: Pick<Commands, 'execute'>) => ({ worker, turns, commands });
  const noSubmit = { execute: () => assert.fail('nothing is submitted before the bind') };
  assert.deepEqual(await publishClaimedCandidate(publishPorts(noSubmit), claimRef, first.candidate), { kind: 'parked', code: 'grant_expired' });
  await setExportExpiry(`'${exportGrant.expiresAt}'::timestamptz`);
  assert.deepEqual(await publishClaimedCandidate(publishPorts(noSubmit), claimRef, first.candidate), { kind: 'parked', code: 'critique_unattested' });
  assert.deepEqual(await effects(), afterBlock);

  // Restart on the same attempt: rebuilt from stored inputs, the same candidate bytes, the same ordered request digests and
  // the one persisted handoff (a replay).
  const again = await assembleClaimedAttempt(attempt, synthesis);
  assert.equal(again.candidate.canonicalBytes, first.candidate.canonicalBytes);
  assert.deepEqual(again.requestDigests, first.requestDigests);
  assert.deepEqual(await turns.handoff(claimRef, again.candidate.plan, again.requestDigests), handoff);
  const resumed = compose(again.requestDigests, again.challenger);
  const reviewed = await resumed.critic.review(worker, again.candidate, again.critique, signal);
  assert.deepEqual([reviewed.kind, 'ready' in reviewed && reviewed.ready], ['reviewed', true], JSON.stringify(reviewed));
  assert.deepEqual(await effects(), { ...afterBlock, starts: 4, sessions: 4, verdicts: 4 });
  // Each attested verdict carries the six readback fields of its own slot; the settled readback is reused after a restart
  // (no new session) and equals what was attested.
  const verdicts = (await withConnection(admin, sql => sql.query(`SELECT body FROM v2.plan_critique_entries
    WHERE scope_id = $1 AND goal_id = $2 AND attested AND body->>'kind' = 'verdict'`, [scope, goal.goalId]))).rows
    .map(row => row.body as { slot: string; requestDigest: string; sessionId: string; invocationId: string; receipt: unknown; usage: unknown });
  for (const [index, request] of again.requests.entries()) {
    const reply = await compose(again.requestDigests, again.challenger).dispatch.run(worker, request, signal);
    assert.equal(reply.kind, 'confirmed');
    if (reply.kind !== 'confirmed') throw new Error('unreachable');
    const fields = reply.receipt as { requestDigest: string; sessionId: string; invocationId: string; receipt: unknown; usage: unknown };
    const verdict = verdicts.find(item => item.slot === request.slot);
    assert.ok(verdict);
    assert.deepEqual([verdict.requestDigest, verdict.sessionId, verdict.invocationId, canonicalDigest(verdict.receipt), canonicalDigest(verdict.usage)],
      [again.requestDigests[index], fields.sessionId, criticInvocations[index], canonicalDigest(fields.receipt), canonicalDigest(fields.usage)]);
  }
  assert.equal(sessions.length, 4);
  assert.equal(new Set(verdicts.map(item => item.sessionId)).size, 4);

  // Bind once at candidate.revision - 1, then the identical envelope through the worker's Commands with the claimed
  // resolver wired in. The publish grant is the attempt's.
  const commands = new Commands(workerBroker.transactions, { gate: new PolicyGate(workerBroker),
    grant: (_caller, { operation }) => Promise.resolve(operation === 'plan.publish' ? receipt.grant : undefined) }, emptyGoalIntake,
  claimedCommandAuthority(undefined, { binding: () => binding, reader: claimedResolverReader({ broker: workerBroker, binding: () => binding,
    claims, planning, open: snapshotOnly(decrypt) }) }));
  const head = async () => z.object({ revision: z.coerce.number(), plan_id: z.string().nullable(), admission_open: z.boolean(), sequence: z.coerce.number() })
    .parse(await one('SELECT revision, plan_id, admission_open, sequence FROM v2.goal_heads WHERE scope_id = $1 AND goal_id = $2', [scope, goal.goalId]));
  const before = await head();
  assert.equal(before.revision, again.candidate.plan.revision - 1);
  const published = await publishClaimedCandidate(publishPorts(commands), claimRef, again.candidate);
  assert.equal(published.kind, 'published', JSON.stringify(published));
  if (published.kind !== 'published') throw new Error('unreachable');
  assert.deepEqual(published.command, claimedPublishCommand(claimRef, again.candidate).command);
  const after = await head();
  assert.deepEqual([after.plan_id, after.admission_open, after.sequence], [claimRef.planId, false, before.sequence + 1]);
  const publishedEffects = { ...afterBlock, starts: 4, sessions: 4, verdicts: 4, plans: 1, inbox: 1, bound: published.command.commandId };
  assert.deepEqual(await effects(), publishedEffects);
  // ACK loss: the same worker rebuilds and resubmits the identical bound envelope; the complete receipt equals the
  // original, and nothing moves.
  const replayed = await publishClaimedCandidate(publishPorts(commands), claimRef, again.candidate);
  assert.deepEqual(replayed, published);
  assert.deepEqual(await head(), after);
  assert.deepEqual(await effects(), publishedEffects);
  assert.equal(sessions.length, 4);
  t.diagnostic(JSON.stringify({ case: 'tgp-publish', durationMs: Math.round(performance.now() - began) }));
}
