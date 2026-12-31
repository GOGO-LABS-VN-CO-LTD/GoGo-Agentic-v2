import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { GoalSchema } from '../../src/contracts/domain.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { telegramIntakeGoalCreatedReply } from '../../src/entry/telegram.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { gogo } from '../contracts/fixtures.ts';
import { workflowQueues } from '../../src/temporal/wire.ts';
import { intakeEvidenceCases, intakeEvidenceState } from './telegram-intake-evidence.ts';
import { telegramPlanningClaimCases } from './telegram-planning-claim.ts';
import { telegramPlanningCommissionCases } from './telegram-planning-commission.ts';
import { telegramPlanningTurnCases, telegramSnapshotTestKey } from './telegram-planning-turns.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import type { ArtifactDecryptor } from '../../src/persistence/brain.ts';
import { prepareClaimedSynthesis, telegramPlanningStartCases } from './telegram-planning-start.ts';
import { telegramProductionLaneFixture, telegramText } from './fixtures/telegram-lane.ts';
import { telegramWorkflowNoticeCases } from './telegram-intake-notices.ts';

// TGP-P1 (#574) against real RLS: the production composition polls one bot through its intake route and serves the
// Goal Topics that route created in the same lane. Telegram and Temporal are faked; PostgreSQL, the 0099/0100 definers
// and GoalIngress's durable wake cursor are real.
export async function telegramProductionLaneCase(t: TestContext, { admin, app, journal, owner, race }:
  { admin: ConnectionPool; app: ConnectionPool; journal: DenialAuthority; owner: TenantContext; race: ConnectionPool }) {
  const { config, route, run, relay, temporal, sent, starts, startArgs, goal, workflow, state, intakeCommission } =
    await telegramProductionLaneFixture(admin, app, journal, owner);
  const commissioned = intakeCommission;
  const lane = { relay };
  const text = telegramText;

  // Temporal is down when the first request commits: the ACK is sent and the Goal stays behind its workflow.
  const first = await run([text(1, '/goal-new@ProjectBot Thêm validation cho input', 501)]);
  assert.deepEqual(first.dispositions.map(({ updateId, disposition }) => [updateId, disposition]), [[1, 'reply']]);
  assert.deepEqual(await state(), { goals: 1, bindings: 1, behind: [goal(501).goalId] });
  assert.deepEqual(starts, []);
  // From an empty manifest to exactly one direct ref: one source, document and artifact, one ACL pair per commissioned
  // reader, the `input` binding and the `direct` origin, an expiry that survives the round trip, intake digest cleared.
  const evidence = { sources: 1, documents: 1, source_acl: 1, document_acl: 1, artifacts: 1, bindings: 1, inputs: 1, directs: 1,
    far: true, pending: 0 };
  assert.deepEqual(await intakeEvidenceState(admin, goal(501)), evidence);

  // One poll: the Owner reads the bound Goal Topic, a foreign sender writes in it, and a new Topic is accepted.
  // goal-status has no provisioned grant for this Goal, so it is denied and recorded without a reply.
  temporal.down = false;
  const second = await run([text(2, '/goal-status@ProjectBot', 501), text(3, 'Bổ sung', 501, { from: { id: 999, is_bot: false } }),
    text(4, 'Thêm regression test cho validation', 503), text(5, 'Wrong chat', 505, { chat: { id: -9999 } })]);
  assert.deepEqual(second.dispositions.map(({ updateId, disposition }) => [updateId, disposition]),
    [[2, 'rejected'], [3, 'rejected'], [4, 'reply'], [5, 'rejected']]);
  assert.deepEqual(sent.map(body => [body.message_thread_id, body.text]),
    [[501, telegramIntakeGoalCreatedReply.text], [503, telegramIntakeGoalCreatedReply.text]]);
  // The new Goal started at intake; the Goal left behind waits for the relay, which needs no Telegram call.
  assert.deepEqual(starts, [workflow(503)]);
  const polled = sent.length;
  assert.deepEqual(await lane.relay(), { checked: 2, woken: 2 });
  assert.equal(sent.length, polled);
  // One workflow per Goal, by its own ID.
  assert.deepEqual([...starts].sort(), [workflow(501), workflow(503)].sort());
  // I6c-3 step 3: every production Goal starts on the claimed planning path (the workflow pins the flag in its snapshot).
  assert.deepEqual(startArgs.map(start => (start as { planning?: unknown }).planning), ['claimed', 'claimed']);
  // I6d 5b-2A review F-15: and on the claimed reasoning route, which only the claimed-only poller polls.
  const claimedQueue = workflowQueues(config.environmentId, gogo).claimedReasoning;
  assert.deepEqual(startArgs.map(start => (start as { reasoningQueue?: unknown }).reasoningQueue), [claimedQueue, claimedQueue]);
  assert.deepEqual(await state(), { goals: 2, bindings: 2, behind: null });
  const decisions = await withConnection(admin, async sql => (await sql.query(`SELECT outcome FROM v2.policy_decisions
    WHERE operation='telegram.command.goal-status'`)).rows);
  assert.deepEqual(decisions, [{ outcome: 'deny' }]);

  // A redelivered batch and an empty poll start nothing again and write no Goal.
  await run([text(4, 'Thêm regression test cho validation', 503)]);
  await lane.relay();
  assert.equal(starts.length, 2);
  assert.deepEqual(await state(), { goals: 2, bindings: 2, behind: null });
  // The duplicate wrote no second evidence row for either Goal.
  assert.deepEqual(await intakeEvidenceState(admin, goal(501)), evidence);
  assert.deepEqual(await intakeEvidenceState(admin, goal(503)), evidence);
  const stored = await withConnection(admin, async sql => GoalSchema.parse((await sql.query(
    'SELECT body FROM v2.goals WHERE scope_id=$1 AND goal_id=$2', [scopeKey(gogo), goal(501).goalId])).rows[0]?.body));
  await intakeEvidenceCases(admin, app, commissioned, stored, route, 1);
  // TGP-P1b step 2: the planning manifest commission and the worker membership, on the same database and Goal.
  const commission = await telegramPlanningCommissionCases({ admin, app, journal, owner, route, goal: goal(501) });
  // Storage commit 1: snapshot pin, canonical synthesis turn and start refusal on the live attempt of goal(501); then the
  // budget cases on both live attempts (goal(501) and goal(503)), whose revocation case runs after goal(503) is revoked.
  await telegramPlanningClaimCases({ admin, goal: goal(501), other: goal(503), owner, commission,
    liveCases: async (receipt, claimRef, claims, other) => {
      const snapshots = new ArtifactEncryption(() => Promise.resolve(telegramSnapshotTestKey));
      const decrypt: ArtifactDecryptor = (keyId, ciphertext, sealed) => keyId === intakeCommission.keyId
        ? intakeCommission.encryption.open(keyId, ciphertext, sealed) : snapshots.open(keyId, ciphertext, sealed);
      const commissioned = { admin, race, claims, worker: commission.worker, workerBroker: commission.workerBroker, binding: commission.binding,
        decrypt };
      const { turn } = await telegramPlanningTurnCases({ ...commissioned, goal: goal(501), receipt, claimRef });
      const second = await prepareClaimedSynthesis(commissioned, { goal: goal(503), ...other });
      return telegramPlanningStartCases(commissioned, { goal: goal(501), receipt, claimRef, turn, turnDigest: canonicalDigest(turn) },
        { goal: goal(503), ...other, ...second });
    } });
  // I6d 5c-2a: the durable workflow notice of an intake Goal, on fresh Goals of the same lane (migration 0136).
  await telegramWorkflowNoticeCases({ admin, race, app, journal, owner, goalArtifacts: intakeCommission.control.goalArtifacts, goal,
    create: async topic => {
      const created = await run([text(9000 + topic, 'Thêm kiểm tra cho thông báo', topic)]);
      assert.deepEqual(created.dispositions.map(({ disposition }) => disposition), ['reply']);
    } });
  t.diagnostic(JSON.stringify({ starts: starts.length, replies: sent.length }));
}
