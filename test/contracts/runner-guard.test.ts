import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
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
    assert.match(result.stderr, /^runner-guard: [^\n]+; no Runner\.Worker parent, job not terminated\n$/);
  });
}

// PRD-F-01: exit 1 alone does not stop `if: always()` steps, because the runner
// runs the hook as an ordinary pre-job step. On deny the guard SIGKILLs its
// Runner.Worker: its parent, or its grandparent when macOS interposes
// `node …/macos-run-invoker.js`. Each tree below is built from symlinks to bash,
// which `ps` reports under the link name on Linux and macOS.
const bash = '/bin/bash';
const deniedEnv = { ...good, GITHUB_REF: 'refs/heads/feature/x' };

type Tree = { top: string; mid?: 'invoker' | 'node-plain' | 'bash' | 'other-invoker' | undefined };

function runTree(t: TestContext, tree: Tree, env: Partial<Record<Vars, string>>) {
  const dir = mkdtempSync(join(tmpdir(), 'runner-guard-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  symlinkSync(bash, join(dir, tree.top));
  symlinkSync(bash, join(dir, 'node'));
  symlinkSync(bash, join(dir, 'nodejs'));
  const invoker = join(dir, 'macos-run-invoker.js');
  writeFileSync(invoker, '"$@"; echo "guard-exit=$?" >&2\n');
  const q = (value: string) => `'${value}'`;
  const guardCall = `${bash} -e ${guard}`;
  const inner = {
    none: guardCall,
    invoker: `${q(join(dir, 'node'))} ${q(invoker)} ${guardCall}`,
    'other-invoker': `${q(join(dir, 'nodejs'))} ${q(invoker)} ${guardCall}`,
    'node-plain': `${q(join(dir, 'node'))} -c ${q(`${guardCall}; echo "guard-exit=$?" >&2`)}`,
    bash: `${bash} -c ${q(`${guardCall}; echo "guard-exit=$?" >&2`)}`,
  }[tree.mid ?? 'none'];
  return spawnSync(join(dir, tree.top), ['-c', `${inner}; echo worker-survived`], {
    env: { PATH: '/usr/bin:/bin', ...env },
    encoding: 'utf8',
  });
}

void test('runner guard deny SIGKILLs a parent named exactly Runner.Worker', t => {
  const result = runTree(t, { top: 'Runner.Worker' }, deniedEnv);
  assert.equal(result.signal, 'SIGKILL');
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /^runner-guard: ref is not refs\/heads\/develop; killed Runner\.Worker pid \d+\n$/);
});

void test('runner guard deny SIGKILLs Runner.Worker through the macOS node invoker', t => {
  const result = runTree(t, { top: 'Runner.Worker', mid: 'invoker' }, deniedEnv);
  assert.equal(result.signal, 'SIGKILL');
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /^runner-guard: ref is not refs\/heads\/develop; killed Runner\.Worker pid \d+\nguard-exit=1\n$/);
});

for (const top of ['Runner.Worker2', 'Runner.Listener', 'runner.worker', 'XRunner.Worker', 'Runner.Worke']) {
  void test(`runner guard deny never kills a lookalike parent: ${top}`, t => {
    const result = runTree(t, { top }, deniedEnv);
    assert.equal(result.signal, null);
    assert.equal(result.status, 0);
    assert.equal(result.stdout, 'worker-survived\n');
    assert.match(result.stderr, /^runner-guard: ref is not refs\/heads\/develop; no Runner\.Worker parent, job not terminated\n$/);
  });
}

for (const mid of ['node-plain', 'bash', 'other-invoker'] as const) {
  void test(`runner guard deny does not walk past a ${mid} parent to Runner.Worker`, t => {
    const result = runTree(t, { top: 'Runner.Worker', mid }, deniedEnv);
    assert.equal(result.signal, null);
    assert.equal(result.stdout, 'worker-survived\n');
    assert.match(result.stderr,
      /^runner-guard: ref is not refs\/heads\/develop; no Runner\.Worker parent, job not terminated\nguard-exit=1\n$/);
  });
}

for (const mid of [undefined, 'invoker'] as const) {
  void test(`runner guard allow kills nothing (${mid ?? 'direct'})`, t => {
    const result = runTree(t, { top: 'Runner.Worker', mid }, good);
    assert.equal(result.signal, null);
    assert.equal(result.status, 0);
    assert.equal(result.stdout, 'worker-survived\n');
    assert.equal(result.stderr, mid ? 'guard-exit=0\n' : '');
  });
}
