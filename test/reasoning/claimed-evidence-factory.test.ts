import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { PolicyRequest } from '../../src/contracts/policy.ts';
import { telegramIntakeRouteId } from '../../src/persistence/telegram-intake.ts';
import type { PrincipalBroker } from '../../src/persistence/policy.ts';
import { claimedEvidenceFactory, claimedEvidenceGrant, claimedPlanningComposition } from '../../src/reasoning/claimed-evidence.ts';
import type { ClaimedEvidenceFactoryPorts } from '../../src/reasoning/claimed-evidence.ts';
import { authenticate, gogo } from '../contracts/fixtures.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { planningLauncherPin, planningTestBrain, planningTestClaims, planningTestKey } from '../fixtures/telegram-planning-manifest.ts';

// TGP-P1b I6c-1 (#574, tgp1b-i6c-design.md §2): the claimed evidence factory's fail-closed edges without storage. The
// live composition (worker Commands, PostgreSQL grants, launcher enablement) runs in telegram-claimed-evidence-factory.ts.
const worker = authenticate('worker');
const environmentId = 'tg-production';
const route = { routeId: telegramIntakeRouteId(environmentId, gogo, '1001', '-2001'), scope: gogo, botId: '1001', chatId: '-2001',
  ownerUserId: '4001', repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox', baseRef: 'main', allowedPaths: ['src', 'test'] };
const claims = planningTestClaims({ environmentId, scope: gogo, route, signerKeyId: planningTestKey().signerKeyId });
const goal = { scope: gogo, goalId: 'tg-' + 'a'.repeat(64) };
const claim = { attemptId: 'tgp-attempt-' + '1'.repeat(64), planId: 'tgp-plan-' + '2'.repeat(64), grantId: 'grant-1',
  grantSetDigest: '3'.repeat(64) };
const evidence = (evidenceId: string) => ({ scope: gogo, brain: planningTestBrain, ref: { evidenceId, revision: 1,
  digest: canonicalDigest(evidenceId) } });
const input = evidence('direct-input');
const files = [evidence('snapshot-file-1'), evidence('snapshot-file-2')];
const signal = new AbortController().signal;

function storage() {
  let touched = 0;
  const broker = { transactions: { run: () => { touched += 1; return Promise.reject(new Error('storage touched')); } } } as unknown as PrincipalBroker<unknown>;
  return { broker, touched: () => touched };
}

function ports(over: Partial<{ stored: unknown; destination: unknown }> = {}) {
  const { broker, touched } = storage();
  const calls = { grantOf: [] as string[], destination: 0 };
  const facts = { goalId: goal.goalId, input, files: files.map((file, index) => ({ path: `src/${index}.ts`, digest: file.ref.digest, evidence: file })) };
  const value: ClaimedEvidenceFactoryPorts = {
    broker, worker, binding: () => { throw new Error('binding unused'); }, open: () => Promise.reject(new Error('open unused')),
    planning: { grantOf: (_claim, binding) => { calls.grantOf.push(binding); return Promise.resolve(undefined); } },
    turns: {
      facts: () => Promise.resolve(facts as never),
      read: () => Promise.resolve(over.stored as never),
      destination: () => { calls.destination += 1; return Promise.resolve((over.destination ?? claims.providerGrantPolicy.launchers.challenger) as never); },
    },
  };
  return { value, calls, touched };
}

const request = (operation: string, purpose: string, resourceId = planningTestBrain) =>
  ({ operation, purpose, resource: { kind: 'brain', scope: gogo, resourceId } }) as unknown as PolicyRequest;

void test('#574 I6c claimed evidence grant: only export/verify and read/reason on the signed Brain; no lookup otherwise', async () => {
  const lookups: string[] = [];
  const planning = { grantOf: (_claim: unknown, binding: string) => { lookups.push(binding); return Promise.resolve(undefined); } };
  const grant = claimedEvidenceGrant({ worker, claims, goal, claim, planning });
  // The right purpose under the wrong operation, and the right operation under the wrong purpose.
  for (const [operation, purpose] of [['evidence.read', 'verify'], ['evidence.export', 'reason'], ['evidence.read', 'export'],
    ['plan.publish', 'reason']] as const) {
    assert.equal(await grant(worker, request(operation, purpose)), undefined, `${operation}/${purpose}`);
  }
  assert.equal(await grant(worker, request('evidence.read', 'reason', 'other-brain')), undefined);
  assert.equal(await grant(authenticate('owner'), request('evidence.read', 'reason')), undefined);
  assert.deepEqual(lookups, []);
  await grant(worker, request('evidence.read', 'reason'));
  await grant(worker, request('evidence.export', 'verify'));
  assert.deepEqual(lookups, ['caller_evidence_read', 'caller_evidence_export']);
});

void test('#574 I6c claimed evidence factory: a file outside the sealed facts denies before storage or destination', async () => {
  const { value, calls, touched } = ports();
  const reader = await claimedEvidenceFactory(value).reader({ claim, claims, goal, role: 'synthesis', signal });
  let consumed = 0;
  const consume = () => { consumed += 1; return 'consumed'; };
  // A file of the same signed Brain that this attempt never sealed (another attempt's snapshot).
  await assert.rejects(reader.use(worker, goal, [files[0]!, evidence('other-attempt-file')], 'export', signal, consume),
    /claimed_evidence_binding/u);
  await assert.rejects(reader.use(worker, goal, [evidence('other-attempt-file')], 'citation', signal, consume), /claimed_evidence_binding/u);
  assert.deepEqual([consumed, touched(), calls.destination, calls.grantOf.length], [0, 0, 0, 0]);
});

void test('#574 I6c claimed evidence factory: an export reaches consume only while the live destination equals the signed pin', async () => {
  const moved = ports({ destination: planningLauncherPin(gogo, 'claude', 'window-2'), stored: { input, evidence: files } });
  const reader = await claimedEvidenceFactory(moved.value).reader({ claim, claims, goal, role: 'challenger', signal });
  let consumed = 0;
  const consume = () => { consumed += 1; return 'consumed'; };
  await assert.rejects(reader.use(worker, goal, [], 'export', signal, consume), /claimed_evidence_destination/u);
  const gone = ports({ destination: null, stored: { input, evidence: files } });
  gone.value.turns.destination = () => { gone.calls.destination += 1; return Promise.resolve(undefined); };
  await assert.rejects((await claimedEvidenceFactory(gone.value).reader({ claim, claims, goal, role: 'challenger', signal }))
    .use(worker, goal, [], 'export', signal, consume), /claimed_evidence_destination/u);
  assert.equal(consumed, 0);
  const live = ports({ stored: { input, evidence: files } });
  const ok = await claimedEvidenceFactory(live.value).reader({ claim, claims, goal, role: 'challenger', signal });
  assert.equal(await ok.use(worker, goal, [], 'export', signal, consume), 'consumed');
  // A read stage never asks for the destination.
  assert.equal(await ok.use(worker, goal, [], 'citation', signal, consume), 'consumed');
  assert.deepEqual([moved.calls.destination, gone.calls.destination, live.calls.destination, consumed], [1, 1, 1, 2]);
});

void test('#574 I6c claimed evidence factory: a retry is checked against the stored turn; a challenger needs one', async () => {
  const changed = ports({ stored: { input, evidence: [files[1]!, files[0]!] } });
  await assert.rejects(claimedEvidenceFactory(changed.value).reader({ claim, claims, goal, role: 'synthesis', signal }), /claimed_evidence_binding/u);
  const first = ports();
  await assert.rejects(claimedEvidenceFactory(first.value).reader({ claim, claims, goal, role: 'challenger', signal }), /claimed_evidence_binding/u);
  // The first synthesis export needs no prepared turn.
  assert.ok(await claimedEvidenceFactory(first.value).reader({ claim, claims, goal, role: 'synthesis', signal }));
  await assert.rejects(claimedEvidenceFactory(first.value).reader({ claim, claims, goal: { ...goal, goalId: 'tg-' + 'b'.repeat(64) },
    role: 'synthesis', signal }), /claimed_evidence_binding/u);
});

void test('#574 I6c claimed composition: missing ports fail closed; no claimed ports, no factory and no claimed resolver', () => {
  const { value } = ports();
  for (const broken of [{ ...value, open: undefined }, { ...value, turns: { ...value.turns, destination: undefined } },
    { ...value, planning: {} }]) {
    assert.throws(() => claimedEvidenceFactory(broken as never), /claimed_evidence_ports_required/u);
  }
  const { broker } = storage();
  const policy = { gate: {} as never, grant: () => Promise.resolve(undefined) };
  const bare = claimedPlanningComposition({ broker, worker, policy, intake: emptyGoalIntake, authority: undefined, ports: undefined });
  assert.equal(bare.evidence, undefined);
  const wired = claimedPlanningComposition({ broker, worker, policy, intake: emptyGoalIntake, authority: undefined,
    ports: { binding: value.binding, open: value.open } });
  assert.ok(wired.evidence);
  assert.equal(typeof wired.evidence.commandPorts.open, 'function');
});
