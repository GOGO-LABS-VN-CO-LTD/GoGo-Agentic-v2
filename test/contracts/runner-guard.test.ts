import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

// R03-SEC-01b: deploy/cognee/runner-guard.sh is the ACTIONS_RUNNER_HOOK_JOB_STARTED
// hook for the dedicated brain-real runner. It admits only the protected develop
// brain-real workflow on schedule or workflow_dispatch; anything else exits 1.
const guard = fileURLToPath(new URL('../../deploy/cognee/runner-guard.sh', import.meta.url));

const repo = 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2';
const workflow = `${repo}/.github/workflows/brain-real.yml@refs/heads/develop`;
type Vars = 'GITHUB_REPOSITORY' | 'GITHUB_WORKFLOW_REF' | 'GITHUB_REF' | 'GITHUB_EVENT_NAME';
const good: Record<Vars, string> = {
  GITHUB_REPOSITORY: repo,
  GITHUB_WORKFLOW_REF: workflow,
  GITHUB_REF: 'refs/heads/develop',
  GITHUB_EVENT_NAME: 'schedule',
};

// The child env is built from scratch: CI itself runs under Actions with real
// GITHUB_* values, which would leak into "missing variable" vectors.
// The runner starts a .sh hook as `bash -e <file>`; mirror that.
function run(env: Partial<Record<Vars, string>>) {
  return spawnSync('bash', ['-e', guard], {
    env: { PATH: '/usr/bin:/bin', ...env },
    encoding: 'utf8',
  });
}

function without(name: Vars): Partial<Record<Vars, string>> {
  const env: Partial<Record<Vars, string>> = { ...good };
  delete env[name];
  return env;
}

void test('runner guard admits the protected develop brain-real workflow', () => {
  for (const event of ['schedule', 'workflow_dispatch']) {
    const result = run({ ...good, GITHUB_EVENT_NAME: event });
    assert.equal(result.status, 0, `${event}: ${result.stderr}`);
    assert.equal(result.stdout, '');
    assert.equal(result.stderr, '');
  }
});

const rejected: [string, Partial<Record<Vars, string>>][] = [
  // Other branch, tag, PR merge ref and lookalike suffixes.
  ['other branch', { ...good, GITHUB_REF: 'refs/heads/feature/GOGO-82-x' }],
  ['master', { ...good, GITHUB_REF: 'refs/heads/master' }],
  ['tag develop', { ...good, GITHUB_REF: 'refs/tags/develop' }],
  ['pull merge ref', { ...good, GITHUB_REF: 'refs/pull/1/merge' }],
  ['ref develop-x', { ...good, GITHUB_REF: 'refs/heads/develop-x' }],
  ['ref developx', { ...good, GITHUB_REF: 'refs/heads/developx' }],
  ['ref develop/x', { ...good, GITHUB_REF: 'refs/heads/develop/x' }],
  ['ref trailing space', { ...good, GITHUB_REF: 'refs/heads/develop ' }],
  ['ref trailing newline', { ...good, GITHUB_REF: 'refs/heads/develop\n' }],
  ['bare develop', { ...good, GITHUB_REF: 'develop' }],
  // Other repository, including suffix and case lookalikes.
  ['other repo', { ...good, GITHUB_REPOSITORY: 'GOGO-LABS-VN-CO-LTD/GoGo-BE' }],
  ['repo suffix', { ...good, GITHUB_REPOSITORY: `${repo}-fork` }],
  ['repo case', { ...good, GITHUB_REPOSITORY: repo.toLowerCase() }],
  ['fork owner', { ...good, GITHUB_REPOSITORY: 'someone/GoGo-Agentic-v2' }],
  // Other workflow file or workflow ref.
  ['other workflow', { ...good, GITHUB_WORKFLOW_REF: `${repo}/.github/workflows/ci.yml@refs/heads/develop` }],
  ['workflow on branch', {
    ...good, GITHUB_WORKFLOW_REF: `${repo}/.github/workflows/brain-real.yml@refs/heads/feature/x`,
  }],
  ['workflow ref develop2', { ...good, GITHUB_WORKFLOW_REF: `${workflow}2` }],
  ['workflow ref develop/x', { ...good, GITHUB_WORKFLOW_REF: `${workflow}/x` }],
  ['workflow brain-real.yml.x', {
    ...good, GITHUB_WORKFLOW_REF: `${repo}/.github/workflows/brain-real.yml.x@refs/heads/develop`,
  }],
  ['workflow brain-realXyml', {
    ...good, GITHUB_WORKFLOW_REF: `${repo}/.github/workflows/brain-realXyml@refs/heads/develop`,
  }],
  ['workflow other repo', {
    ...good, GITHUB_WORKFLOW_REF: 'someone/GoGo-Agentic-v2/.github/workflows/brain-real.yml@refs/heads/develop',
  }],
  ['workflow tag', { ...good, GITHUB_WORKFLOW_REF: `${repo}/.github/workflows/brain-real.yml@refs/tags/develop` }],
  // Events other than schedule and workflow_dispatch.
  ['pull_request', { ...good, GITHUB_EVENT_NAME: 'pull_request' }],
  ['pull_request_target', { ...good, GITHUB_EVENT_NAME: 'pull_request_target' }],
  ['push', { ...good, GITHUB_EVENT_NAME: 'push' }],
  ['workflow_run', { ...good, GITHUB_EVENT_NAME: 'workflow_run' }],
  ['event case', { ...good, GITHUB_EVENT_NAME: 'Schedule' }],
  ['event trailing space', { ...good, GITHUB_EVENT_NAME: 'schedule ' }],
  ['event list', { ...good, GITHUB_EVENT_NAME: 'schedule,pull_request' }],
  ['event prefix', { ...good, GITHUB_EVENT_NAME: 'workflow_dispatch_x' }],
  // Each variable unset, then empty.
  ...(Object.keys(good) as Vars[]).flatMap((name): [string, Partial<Record<Vars, string>>][] => [
    [`${name} unset`, without(name)],
    [`${name} empty`, { ...good, [name]: '' }],
  ]),
  ['all unset', {}],
];

for (const [name, env] of rejected) {
  void test(`runner guard rejects: ${name}`, () => {
    const result = run(env);
    assert.equal(result.status, 1, `exit ${String(result.status)}: ${result.stderr}`);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, /^runner-guard: [^\n]+\n$/);
  });
}
