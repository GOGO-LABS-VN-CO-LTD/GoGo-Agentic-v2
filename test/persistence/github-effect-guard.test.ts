import assert from 'node:assert/strict';
import { test } from 'node:test';
import { requireGitHubEffect } from '../../src/persistence/github-effect-guard.ts';
import { approvedAction, authenticate, effectAuthority, planAuthority, task } from '../contracts/fixtures.ts';

const sha = 'a'.repeat(40);
const feature = 'refs/heads/feature/github-effect-guard';
const action = {
  ...approvedAction,
  capability: { ...approvedAction.capability, action: 'push' },
  tool: { ...approvedAction.tool!, destination: 'github' },
};
const live = planAuthority([{ ...task, baseRevision: sha, allowedActions: [action] }]);
const { plan } = live;
const intent = { ...effectAuthority(live, null).recordedIntent, approvedAction: action };
const context = authenticate('worker');
const withoutSha = {
  repositoryId: task.repositoryId, installationId: plan.planning.repositories[0]!.installationId,
  refspec: `${feature}:${feature}`, force: false,
};
const args = { ...withoutSha, expectedSha: sha };

void test('GitHub effect guard accepts a scoped feature push with the verified GitHub SHA', () => {
  requireGitHubEffect(context, intent, plan, args, sha);
});

void test('GitHub effect guard requires the authenticated product and the planned repository and installation', () => {
  assert.throws(() => requireGitHubEffect(authenticate('b'), intent, plan, args, sha), /invalid_or_stale_scope/);
  assert.throws(() => requireGitHubEffect(context, intent, plan, { ...args, repositoryId: 'other-repo' }, sha),
    /github_repository_mismatch/);
  assert.throws(() => requireGitHubEffect(context, intent, plan, { ...args, installationId: 'other-installation' }, sha),
    /github_installation_mismatch/);
  const [binding] = plan.planning.repositories;
  assert.ok(binding);
  for (const repositories of [[], [binding, { ...binding, installationId: 'other-installation' }]]) {
    assert.throws(() => requireGitHubEffect(context, intent, { ...plan, planning: { ...plan.planning, repositories } }, args, sha),
      /github_repository_binding_unavailable/);
  }
});

void test('GitHub effect guard rejects force flags, ambiguous refspecs and missing or stale SHAs', () => {
  for (const unsafe of [
    { ...args, force: true }, { ...args, refspec: '+' + args.refspec },
    { ...args, refspec: 'refs/heads/*:refs/heads/*' }, { ...args, refspec: `${feature}:feature` },
    withoutSha, { ...args, expectedSha: 'b'.repeat(40) },
  ]) {
    assert.throws(() => requireGitHubEffect(context, intent, plan, unsafe, sha), /github_unsafe_push/);
  }
});

void test('GitHub effect guard rejects both spellings of the master destination', () => {
  for (const target of ['master', 'refs/heads/master']) {
    assert.throws(() => requireGitHubEffect(context, intent, plan, { ...args, refspec: `${feature}:${target}` }, sha),
      /github_master_push_denied/);
  }
});
