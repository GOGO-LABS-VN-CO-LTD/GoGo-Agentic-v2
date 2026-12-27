import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { PolicyRequest } from '../../src/contracts/policy.ts';
import type { ArtifactDecryptor } from '../../src/persistence/brain.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import type { DenialJournal } from '../../src/persistence/journal.ts';
import { PolicyGate } from '../../src/persistence/policy.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { TelegramPlanningAttempts } from '../../src/persistence/telegram-planning-claim.ts';
import { claimedEvidenceGrant, claimedPlanningComposition } from '../../src/reasoning/claimed-evidence.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { claimedWorkerComposition, snapshotOnly } from './fixtures/claimed-attempt.ts';
import { boundForPublish, twoGoalLane } from './telegram-claimed-races.ts';

const signal = new AbortController().signal;

// TGP-P1b I6c-1 (#574, tgp1b-i6c-design.md §2) on real roles, through the reasoning worker's production composition
// (claimedPlanningComposition: one claimed evidence factory, its ports wired into the worker Commands):
// * a file of the same signed Brain sealed by another attempt is refused by the factory's reader before anything is
//   consumed (no prompt, so no provider call);
// * the claimed grant port answers no grant for the right purpose under the wrong operation, without a grant lookup;
// * an export after the role's launcher was disabled (destination changed after seal) is refused with
//   `claimed_evidence_destination` before anything is consumed;
// * a worker Commands without the claimed resolver denies a claimed plan ID before its permissive generic authority is
//   ever called: zero plan rows;
// * positive: direct input and two snapshot files, a fresh composition (restart) publishes exactly once, a replay adds
//   nothing, and the publish review opens no key but the snapshot key (zero intake-key lookups).
export async function telegramClaimedEvidenceFactoryCase(t: TestContext, db: { admin: ConnectionPool; app: ConnectionPool;
  runtimeAdmin: ConnectionPool; attester: ConnectionPool; journal: DenialJournal; owner: TenantContext }) {
  const began = performance.now();
  const { lane, attempt } = await twoGoalLane(db, 'pg-i6c-factory');
  const first = await attempt(601);
  const other = await attempt(602);
  assert.equal(first.turn.evidence.length, 2);
  assert.equal(first.claims.providerGrantPolicy.brainId, other.claims.providerGrantPolicy.brainId);
  let consumed = 0;
  const consume = () => { consumed += 1; return 'consumed'; };

  // RED 1: another attempt's file of the same signed Brain.
  const { evidence } = claimedWorkerComposition(first);
  const challenger = await evidence.reader({ claim: first.claimRef, claims: first.claims, goal: first.goal, role: 'challenger', signal });
  await assert.rejects(challenger.use(first.worker, first.goal, [other.turn.evidence[0]!], 'export', signal, consume),
    /claimed_evidence_binding/u);
  await assert.rejects(challenger.use(first.worker, first.goal, [first.turn.evidence[0]!, other.turn.evidence[1]!], 'citation', signal,
    consume), /claimed_evidence_binding/u);
  assert.equal(consumed, 0);

  // RED 2: the right purpose under the wrong operation (and the reverse) gets no grant and no lookup; the right pairs do.
  const attempts = new TelegramPlanningAttempts(first.workerBroker.transactions, first.worker, () => first.binding);
  const lookups: string[] = [];
  const grant = claimedEvidenceGrant({ worker: first.worker, claims: first.claims, goal: first.goal, claim: first.claimRef,
    planning: { grantOf: (claim, binding) => { lookups.push(binding); return attempts.grantOf(claim, binding); } } });
  const brain = { kind: 'brain', scope: first.goal.scope, resourceId: first.claims.providerGrantPolicy.brainId };
  const asked = (operation: string, purpose: string) => grant(first.worker, { operation, purpose, resource: brain } as unknown as PolicyRequest);
  assert.equal(await asked('evidence.read', 'verify'), undefined);
  assert.equal(await asked('evidence.export', 'reason'), undefined);
  assert.deepEqual(lookups, []);
  assert.ok(await asked('evidence.read', 'reason'));
  assert.ok(await asked('evidence.export', 'verify'));
  assert.deepEqual(lookups, ['caller_evidence_read', 'caller_evidence_export']);

  // RED 3: the challenger launcher disabled after the synthesis turn was sealed.
  const scope = scopeKey(first.goal.scope);
  const launcher = first.claims.providerGrantPolicy.launchers.challenger;
  const enable = (enabled: boolean) => withConnection(db.admin, client => transaction(client, sql => sql.query(
    'UPDATE v2.tool_enablement SET enabled = $4 WHERE scope_id = $1 AND manifest_id = $2 AND manifest_version = $3',
    [scope, launcher.manifestId, launcher.manifestVersion, enabled])));
  await enable(false);
  await assert.rejects(challenger.use(first.worker, first.goal, [first.turn.evidence[0]!], 'export', signal, consume),
    /claimed_evidence_destination/u);
  assert.equal(consumed, 0);
  await enable(true);
  assert.equal(await challenger.use(first.worker, first.goal, [first.turn.evidence[0]!], 'export', signal, consume), 'consumed');

  // The candidate reviewed (critic slots attested) and the publish bound, readers from the factory.
  const bound = await boundForPublish(t, { admin: db.admin, attester: db.attester, journal: db.journal }, first);

  // RED 4: worker Commands composed without claimed ports; its generic authority would allow anything.
  let generic = 0;
  const permissive = { resolvePlanDigests: () => { generic += 1; return Promise.resolve({} as never); },
    resolveDecision: () => { generic += 1; return Promise.resolve({} as never); },
    resolveReplan: () => { generic += 1; return Promise.resolve({} as never); } } as unknown as CommandAuthority;
  const policy = { gate: new PolicyGate(first.workerBroker), grant: (_caller: TenantContext, { operation }: PolicyRequest) =>
    Promise.resolve(operation === 'plan.publish' ? first.receipt.grant : undefined) };
  const unresolved = claimedPlanningComposition({ broker: first.workerBroker, worker: first.worker, policy, intake: emptyGoalIntake,
    authority: permissive, ports: undefined });
  assert.equal(unresolved.evidence, undefined);
  await assert.rejects(unresolved.commands.execute(first.worker, bound.command), /claimed_plan_resolver_required/u);
  assert.equal(generic, 0);
  assert.deepEqual(await bound.state(), bound.before);

  // Positive: a fresh composition (restart) publishes once; a replay adds nothing; only the snapshot key is opened.
  const intakeKey = lane.intakeCommission.keyId;
  const opened: string[] = [];
  // Every key the review asks for is recorded before the snapshot-only port refuses anything else.
  const snapshotKey = snapshotOnly(first.decrypt);
  const recording: ArtifactDecryptor = (keyId, ciphertext, sealed) => { opened.push(keyId); return snapshotKey(keyId, ciphertext, sealed); };
  const restarted = claimedPlanningComposition({ broker: first.workerBroker, worker: first.worker, policy, intake: emptyGoalIntake,
    authority: undefined, ports: { binding: () => first.binding, open: recording } });
  const event = await restarted.commands.execute(first.worker, bound.command);
  const after = await bound.state();
  assert.deepEqual([after.plans, after.inbox, after.plan_id, after.admission_open], [1, 1, first.claimRef.planId, false]);
  assert.equal(event.kind, 'goal_phase');
  const replay = await claimedWorkerComposition(first).commands.execute(first.worker, bound.command);
  assert.equal(replay.eventId, event.eventId);
  assert.deepEqual(await bound.state(), after);
  assert.ok(opened.length > 0);
  assert.deepEqual(opened.filter(keyId => keyId === intakeKey), []);
  t.diagnostic(`telegram claimed evidence factory case ${Math.round(performance.now() - began)} ms`);
}
