import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { Client } from '@temporalio/client';
import { ContextCollector, EvidenceFailure, registeredEvidence } from '../../src/context/collection.ts';
import { sha256, planDigest } from '../../src/contracts/digests.ts';
import type { Grant, GrantRef, Resource } from '../../src/contracts/expansion.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { PolicyRequest } from '../../src/contracts/policy.ts';
import { BrainQueries } from '../../src/persistence/brain.ts';
import { Commands } from '../../src/persistence/commands.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { OwnerReview, gogoGoal, telegramReview } from '../../src/planning/review-ingress.ts';
import { GoalIngress, scopedGoalCli } from '../../src/temporal/ingress.ts';
import { callback, evidence, gogo, owner, planAuthority, productB, session } from '../contracts/fixtures.ts';
import { fixtureDeployment, fixturePolicyDigest } from '../integration/pg-fixture.ts';
import { address, RecordingTelegram, replaySession } from '../fixtures/telegram-review.ts';

const path = { scope: gogo, goalId: planAuthority().plan.path.goalId };
const cli = createTrustedAdapter(() => session(owner, gogo, 'owner'))(null);
const command = { path, commandId: 'command-1', eventId: 'event-1', correlationId: 'correlation-1', expectedRevision: 0 };
const roleContext = (role: typeof cli.principal.role, channel: typeof cli.channel = 'cli') => createTrustedAdapter(() => ({
  ...session(owner, gogo, role), channel,
}))(null);

async function harness(context = cli, options: { grant?: boolean; exportAllowed?: boolean; purposes?: readonly string[] } = {}) {
  const writes: string[] = [];
  const decisions: { outcome: 'allow' | 'deny'; operation: string; value: unknown }[] = [];
  let grant: Grant | undefined;
  const pool: ConnectionPool = {
    end: () => Promise.resolve(),
    connect: () => Promise.resolve({
      release() {},
      query(statement, args = []) {
        const rows: Record<string, unknown>[] = [];
        if (statement.includes('v2.lock_open_gate')) rows.push({ ready: true });
        else if (statement.includes('v2.resolve_principal') && args[2] === scopeKey(context.principal.scope)) rows.push({
          scope_id: args[2], actor_id: context.principal.subject.actorId, principal_id: context.principal.subject.principalId,
          role: context.principal.role, epoch: context.scopeEpoch,
        });
        else if (statement.includes('v2.policy_facts')) rows.push({
          role: context.principal.role, active: true, epoch: context.scopeEpoch,
          purposes: options.purposes ?? ['command', 'planning', 'execution', 'owner-review', 'reason', 'verify'],
          privileges: ['command', 'goal_read', 'read', 'export'], environment_id: fixtureDeployment.environmentId,
          policy_digest: fixturePolicyDigest, now: new Date('2026-11-21T00:00:00Z'),
        });
        else if (statement.includes('v2.policy_caller_grants') && grant) rows.push({ body: grant });
        else if (statement.includes('v2.record_policy_denial')) decisions.push({ outcome: 'deny', operation: String(args[1]), value: args[2] });
        else if (statement.includes('v2.record_policy_allow')) decisions.push({ outcome: 'allow', operation: String(args[1]), value: args[3] });
        else if (statement.includes('SELECT v2.binding')) rows.push({ allowed: true });
        else if (statement.includes('SELECT h.* FROM v2.goal_heads')) rows.push({
          revision: 1, sequence: 1, scope_epoch: context.scopeEpoch, plan_id: null, admission_open: false,
        });
        else if (/^(INSERT|UPDATE|DELETE) /i.test(statement)) writes.push(statement);
        return Promise.resolve({ rows, rowCount: rows.length });
      },
    }),
  };
  const principals = new PrincipalBroker(pool, { head: () => Promise.resolve(genesis) }, fixtureDeployment,
    (credential: string) => Promise.resolve({ channel: context.channel, externalId: context.telegram?.userId ?? credential,
      sessionId: context.sessionId, ...(context.telegram && { telegram: context.telegram }) }), gogo);
  const resolved = await principals.resolve('fixture-credential', context.principal.scope);
  const gate = new PolicyGate(principals);
  const policy = { gate, grant: (_context: typeof cli, request: Readonly<PolicyRequest>): Promise<GrantRef | undefined> => {
    if (options.grant !== true) return Promise.resolve(undefined);
    const action = request.operation === 'evidence.export' ? 'export' : 'read';
    grant = direct(request.resource, request.purpose, action, options.exportAllowed === true, context);
    return Promise.resolve({ grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch });
  } };
  const commands = new Commands(principals.transactions, policy);
  const ingress = new GoalIngress(principals.transactions, commands, {} as Client, fixtureDeployment.environmentId, policy);
  return { context: resolved, principals, gate, policy, commands, ingress, writes, decisions };
}

function direct(resource: Resource, purpose: string, action: string, exportAllowed: boolean, context: typeof cli): Grant {
  return { version: 1, kind: 'direct', grantId: 's4a-grant', revision: 1, revokeEpoch: 1, policyVersion: 'test-grants',
    grantor: context.principal.subject, grantee: context.principal.subject, granteeScope: context.principal.scope,
    issuedAt: '2020-01-01T00:00:00Z', expiresAt: '2300-01-01T00:00:00Z', delegationAllowed: false,
    capability: { version: 1, capabilityId: 's4a-capability', resource, action, purpose, exportAllowed } };
}

void test('S4a R-ROLE-1 command privilege cannot override the registered role at submit', async () => {
  const cases = [
    [roleContext('employee'), { ...command, kind: 'resolve_replan_exhaustion', triggerDigest: sha256('trigger'),
      planDigest: planDigest(planAuthority().plan), decision: 'end' }, 'replan.resolve_exhaustion'],
    [roleContext('employee'), { ...command, kind: 'goal_control', control: { kind: 'stop' } }, 'goal.control.owner'],
    [roleContext('admin'), { ...command, kind: 'record_decision', callback: callback(planAuthority()) }, 'plan.decide'],
  ] as const;
  for (const [context, input, operation] of cases) {
    const f = await harness(context);
    await assert.rejects(f.ingress.submit(f.context, input), PolicyDenied);
    assert.deepEqual(f.decisions, [{ outcome: 'deny', operation, value: 'role_not_allowed' }]);
    assert.deepEqual(f.writes, []);
  }
});

void test('S4a R-APR-1/R-APR-2 human admission, worker signing and model text are refused', async () => {
  const f = await harness();
  await assert.rejects(f.commands.execute(f.context, { ...command, kind: 'admit_plan', approvalId: 'approval-1' }), PolicyDenied);
  assert.deepEqual(f.decisions, [{ outcome: 'deny', operation: 'plan.admit', value: 'channel_not_allowed' }]);
  const service = roleContext('service', 'worker');
  const worker = await harness(service);
  await assert.rejects(worker.commands.execute(worker.context, { ...command, kind: 'record_decision', callback: callback(planAuthority()) }), PolicyDenied);
  assert.deepEqual(worker.decisions, [{ outcome: 'deny', operation: 'plan.decide', value: 'channel_not_allowed' }]);
  await assert.rejects(worker.commands.execute(worker.context, 'approved'), { name: 'ZodError' });
  assert.deepEqual([...worker.writes, ...f.writes], []);
});

void test('S4a R-APR-2 Telegram delivery needs an ingress receipt before the domain command', async () => {
  const topic = replaySession(cli, path)(address);
  const f = await harness(topic);
  const gateway = new RecordingTelegram(() => f.context);
  const reviews = new OwnerReview(f.principals.transactions, { submit: () => assert.fail('review reached command') }, f.policy);
  await assert.rejects(telegramReview(reviews, gateway, { path, address, verified: true, input: {
    command: '/goal-approve', callbackData: 'c497a8bb-91ed-4b36-ae6c-dc0faa0e22c2.ABCDEF1234567890123456', response: { kind: 'approve' },
  } }), PolicyDenied);
  assert.deepEqual(f.decisions.map(({ outcome, operation }) => [outcome, operation]), [['deny', 'telegram.command.goal-approve']]);
  assert.deepEqual(f.writes, []);
});

void test('S4a R-B-POS-1 B CLI status uses the explicit bound scope and a read receipt', async () => {
  const b = createTrustedAdapter(() => session(owner, productB, 'owner'))(null);
  const f = await harness(b, { grant: true });
  const result: string[] = [];
  const cliArgs = ['status', 'b-goal'];
  const run = (argv: string[]) => scopedGoalCli(f.ingress, f.principals, 'b-credential', argv, line => result.push(line));
  await assert.rejects(run(cliArgs), /explicit_goal_scope_required/);
  await assert.rejects(run(['--scope', JSON.stringify(gogo), ...cliArgs]), /invalid_principal_binding/);
  await run(['--scope', JSON.stringify(productB), ...cliArgs]);
  assert.match(result[0] ?? '', /"commandRevision":1/);
  assert.deepEqual(f.decisions, [{ outcome: 'allow', operation: 'goal.read', value: { kind: 'read' } }]);
  const reviews = new OwnerReview(f.principals.transactions, { submit: () => assert.fail('unexpected dispatch') }, f.policy);
  await assert.rejects(gogoGoal(reviews, f.context, ['status', 'b-goal']), PolicyDenied);
  assert.equal(f.decisions.at(-1)?.value, 'policy_sql_recheck_denied');
  await assert.rejects(reviews.respond(f.context, path, 'c497a8bb-91ed-4b36-ae6c-dc0faa0e22c2', { kind: 'approve' },
    { kind: 'cli', digest: planDigest(planAuthority().plan), task: false }), PolicyDenied);
  assert.deepEqual(f.decisions.at(-1), { outcome: 'deny', operation: 'owner_review.respond', value: 'cross_scope_resource' });
});

void test('S4a operator list and redrive are denied before Temporal without their scoped grants', async () => {
  const f = await harness();
  await assert.rejects(f.ingress.operatorCli(f.context, ['list'], () => assert.fail('unauthorized list')), PolicyDenied);
  await assert.rejects(f.ingress.redrive(f.context, path, { incidentId: 'c497a8bb-91ed-4b36-ae6c-dc0faa0e22c2', parkGeneration: 1 }), PolicyDenied);
  assert.deepEqual(f.decisions, ['scope.read', 'goal.read'].map(operation => ({
    outcome: 'deny', operation, value: 'grant_invalid_or_expired',
  })));
});

void test('S4a R-EXP-1 export denies before emission without export permission, consent, or purpose', async () => {
  for (const [options, consent, code] of [
    [{ grant: true }, true, 'grant_subject_action_resource_mismatch'],
    [{ grant: true, exportAllowed: true }, false, 'policy_sql_recheck_denied'],
    [{ grant: true, exportAllowed: true, purposes: ['reason'] }, true, 'role_not_allowed'],
  ] as const) {
    const f = await harness(cli, options);
    const brain = new BrainQueries(f.policy);
    const item = { scope: gogo, brain: 'brain', ref: evidence };
    const collector = new ContextCollector(f.principals.transactions, { read: 'reason', export: 'verify' },
      () => Promise.resolve(undefined), () => {}, f.policy, () => Promise.resolve(consent));
    await assert.rejects(brain.export(f.context, 'verify', gogo, 'brain', () => Promise.resolve(consent), () => assert.fail('emitted')), PolicyDenied);
    await assert.rejects(collector.use(f.context, path, [item], 'export', new AbortController().signal, () => assert.fail('readout')),
      (error: unknown) => error instanceof EvidenceFailure && error.code === 'evidence_denied');
    assert.deepEqual(f.decisions, Array.from({ length: 2 }, () => ({ outcome: 'deny', operation: 'evidence.export', value: code })));
  }
});

void test('S4a evidence read gate precedes the reader and the export grant exposes only the exact evidence', async () => {
  const bytes = Buffer.from('s4a permitted evidence');
  const digest = sha256(bytes);
  const item = { scope: gogo, brain: 'brain', ref: { ...evidence, digest } };
  const origin = { kind: 'source' as const, locator: 'fixture', sourceRevision: 'source-revision' };
  let reads = 0;
  const resolve = registeredEvidence([{ binding: { path, evidence: item, origin, adapterId: 's4a-adapter', read: null, export: null }, reader: {
    observe: () => Promise.resolve({ origin, collector: 's4a-collector', collectedAt: '2026-11-20T00:00:00Z',
      freshUntil: '2026-11-22T00:00:00Z', corpusRevision: 'corpus-revision', brainAclRevision: digest, contentDigest: digest,
      lineage: [{ scope: gogo, brain: item.brain, documentId: 'document', documentRevision: 1, documentAclRevision: 1,
        sourceId: 'source', sourceRevision: origin.sourceRevision, sourceAclRevision: 1, documentDigest: digest, sourceDigest: digest }],
    }),
    read: () => { reads++; return Promise.resolve(bytes); },
  } }]);
  const denied = await harness();
  const allowed = await harness(cli, { grant: true, exportAllowed: true });
  const collector = (f: typeof denied) => new ContextCollector(f.principals.transactions, { read: 'reason', export: 'verify' },
    resolve, () => {}, f.policy, () => Promise.resolve(true), () => Date.parse('2026-11-21T00:00:00Z'));
  const signal = new AbortController().signal;
  await assert.rejects(new BrainQueries(denied.policy).documents(denied.context, 'reason', gogo, 'brain'), PolicyDenied);
  await assert.rejects(collector(denied).use(denied.context, path, [item], 'assembly', signal, () => assert.fail('ungranted readout')), EvidenceFailure);
  assert.equal(reads, 0);
  assert.deepEqual(denied.decisions, Array.from({ length: 2 }, () => ({ outcome: 'deny', operation: 'evidence.read', value: 'grant_invalid_or_expired' })));
  const collected = await collector(allowed).use(allowed.context, path, [item], 'export', signal, result => result.map(entry => entry.ref));
  assert.equal(reads, 1);
  assert.deepEqual(collected, [item.ref]);
  assert.deepEqual(allowed.decisions, [{ outcome: 'allow', operation: 'evidence.export', value: { kind: 'read' } }]);
});
