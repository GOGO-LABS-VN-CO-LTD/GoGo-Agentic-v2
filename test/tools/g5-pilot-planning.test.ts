import assert from 'node:assert/strict';
import { chmod, mkdir, mkdtemp, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { planBytes, sha256 } from '../../src/contracts/digests.ts';
import { parsePilotDraft, readPilotOpenRouterKey, requirePilotCandidate } from '../../src/entry/g5-pilot-planning.ts';
import { planAuthority } from '../contracts/fixtures.ts';

void test('pilot draft parser rejects additional properties and alternative plans', () => {
  const { plan } = planAuthority();
  const task = plan.tasks[0]!;
  const reply = { alternatives: [], candidate: {
    interpretation: 'Deliver the bounded proof', estimate: { minutes: 1, costMicrodollars: 0 },
    risk: 'low', riskNotes: [], ownerQuestions: [], evidence: plan.evidence,
    claims: [{ kind: 'verified_fact', statement: 'Proof required', quote: 'Proof required', citation: plan.evidence[0] }],
    tasks: [{ taskId: task.path.taskId, title: task.title, repositoryId: task.repositoryId, risk: 'low',
      dependencies: [], allowedPaths: task.allowedPaths, commands: [], checks: ['proof'], actions: [],
      evidence: plan.evidence, produces: [], consumes: [] }],
  } };
  assert.deepEqual(parsePilotDraft(reply), reply);
  assert.throws(() => parsePilotDraft({ ...reply, extra: true }), /invalid_planner_output/u);
  assert.throws(() => parsePilotDraft({ ...reply, alternatives: [{ planId: 'other', reason: 'Other', draft: reply.candidate }] }),
    /invalid_planner_output/u);
});

void test('pilot envelope rejects changes to command argv, DoD, actions, scope and check bindings', () => {
  const { plan } = planAuthority();
  const envelope = { plan, task: plan.tasks[0]!, checks: plan.planning.checks, installationId: plan.planning.repositories[0]!.installationId };
  const artifact = (input = plan) => {
    const canonicalBytes = planBytes(input);
    return { plan: input, canonicalBytes, digest: sha256(canonicalBytes) };
  };
  assert.equal(requirePilotCandidate(artifact(), envelope).digest, sha256(planBytes(plan)));
  const mutations: ((copy: typeof plan) => void)[] = [
    copy => { copy.tasks[0]!.commands[0]!.argv.push('extra'); },
    copy => { copy.tasks[0]!.dod[0]!.assertion = 'Different requirement'; },
    copy => { copy.tasks[0]!.allowedActions = []; },
    copy => { copy.scopeEpoch++; },
    copy => { copy.path.goalId = 'another-run'; },
    copy => { copy.tasks[0]!.baseRevision = 'different-base'; },
    copy => { copy.tasks[0]!.repositoryId = 'wrong-repository'; },
    copy => { copy.tasks[0]!.allowedPaths = ['extra-file']; },
    copy => { copy.planning.repositories[0]!.installationId = 'different-installation'; },
    copy => { copy.planning.checks[0]!.bindings[0]!.commandId = 'other'; },
  ];
  for (const mutate of mutations) {
    const changed = structuredClone(plan);
    mutate(changed);
    assert.throws(() => requirePilotCandidate(artifact(changed), envelope));
  }
});

void test('pilot candidate requires the exact canonical bytes and their digest', () => {
  const { plan } = planAuthority();
  const envelope = { plan, task: plan.tasks[0]!, checks: plan.planning.checks, installationId: plan.planning.repositories[0]!.installationId };
  const canonicalBytes = planBytes(plan);
  assert.throws(() => requirePilotCandidate({ plan, canonicalBytes: canonicalBytes + '\n', digest: sha256(canonicalBytes + '\n') },
    envelope), /invalid_candidate_digest/u);
  assert.throws(() => requirePilotCandidate({ plan, canonicalBytes, digest: sha256('different output') }, envelope),
    /invalid_candidate_digest/u);
});

void test('planner credential requires private directory, private file and the same non-symlink path', async t => {
  const directory = await realpath(await mkdtemp(join(tmpdir(), 'pilot-key-')));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const key = join(directory, 'key');
  const alias = join(directory, 'alias');
  const canary = 'fixture-private-key';
  await writeFile(key, canary + '\n', { mode: 0o600 });
  assert.equal(await readPilotOpenRouterKey(key, []), canary);
  await assert.rejects(readPilotOpenRouterKey(key, [directory]), /planner_credential/u);
  await symlink(key, alias);
  await assert.rejects(readPilotOpenRouterKey(alias, []), /planner_credential/u);
  await chmod(key, 0o644);
  await assert.rejects(readPilotOpenRouterKey(key, []), /planner_credential/u);
  const publicDirectory = join(directory, 'public');
  await mkdir(publicDirectory);
  await chmod(publicDirectory, 0o755);
  const publicKey = join(publicDirectory, 'key');
  await writeFile(publicKey, canary, { mode: 0o600 });
  await assert.rejects(readPilotOpenRouterKey(publicKey, []), /planner_credential/u);
});
