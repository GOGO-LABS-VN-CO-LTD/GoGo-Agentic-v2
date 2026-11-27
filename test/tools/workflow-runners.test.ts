import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { parse } from 'yaml';

// Issue #132 (Owner 2026-11-25): GitHub-hosted runners are blocked by billing; jobs move to the Mac mini
// pool where they may, otherwise to Sengi or Blacksmith. Three rules hold whatever the assignment:
// (a) candidate code never runs on a self-hosted host (Owner 2026-11-22, ci.yml `v2`), EXCEPT the named
//     ci.yml pool jobs below (`ciPoolJobs`, Owner 2026-11-25 "Làm đi", TEMPORARY until GitHub billing
//     recovers, revert before the supervised pilot);
// (b) the App key (`ADMISSION_APP_PRIVATE_KEY`, environment `trusted-admission`) never reaches one;
// (c) the admission guest needs Linux KVM.
// On pull_request (and any push or dispatch from a branch) the workflow YAML is itself candidate input,
// so a self-hosted job is allowed only in a workflow GitHub reads from develop, and only with a develop
// guard where a dispatch could pick another ref.
// Limit (#132 F-03): this test only catches a regression in develop's own YAML. A branch or PR can edit or
// delete it before CI runs, and its YAML can target any runner the repository may use. Which workflows,
// refs and repositories may reach a self-hosted runner is decided by GitHub's runner-group settings
// (and the brain-real host hook), not here.

type Job = Record<string, unknown> & { 'runs-on'?: unknown; if?: unknown; needs?: unknown; steps?: unknown };
type Workflow = { on: unknown; env?: unknown; permissions?: unknown; jobs: Record<string, Job> };

const macMini = { group: 'gogo-pool', labels: ['self-hosted', 'macOS', 'ARM64', 'gogo-shared'] };
const blacksmith = 'blacksmith-4vcpu-ubuntu-2604';
const sengi = 'sengi-basic-2-ubuntu-2404';
// Owner design (R03-SEC-01b): the brain-real job checks out an authorized candidate on its own guarded group.
const brainRealRunner = { group: 'brain-real', labels: ['self-hosted', 'macOS', 'ARM64'] };

// Owner 2026-11-25 ("Làm đi", dev/policy/decisions-log.md, issue #132): TEMPORARY, during V2 development and
// until GitHub billing recovers, these ci.yml jobs run PR candidate code on `gogo-pool` to cut Blacksmith
// billing. Revert before the supervised pilot. The exception lifts only the candidate rules (branch-controlled
// YAML, develop guard, candidate reference, candidate checkout ref); the App key, secrets and environment
// rules still apply, and only on this exact runner. Shards that need Linux stay in `integration-suite-linux`.
const ciPoolJobs = ['scope', 'v2', 'integration-suite'] as const;
const ciCandidateJobs = new Set<string>([...ciPoolJobs, 'integration-suite-linux']);
const ciCandidateRef = '${{ github.event.pull_request.head.sha || github.sha }}';
const ciProtectedRef = "${{ (github.base_ref == 'develop' || github.base_ref == 'master') && github.event.pull_request.base.sha || " +
  "(github.ref == 'refs/heads/develop' || github.ref == 'refs/heads/master') && github.sha || 'refs/heads/develop' }}";

const expected: Record<string, Record<string, unknown>> = {
  // #143-a: KVM guest measurement, dispatch from develop only; pull requests only compile without privileges.
  'brain-dispatch-window.yml': { compile: blacksmith, refuse: blacksmith, measure: blacksmith },
  'brain-real.yml': { preflight: blacksmith, 'brain-real': brainRealRunner },
  'ci.yml': { scope: macMini, receipts: blacksmith, v2: macMini, 'integration-suite': macMini, 'integration-suite-linux': blacksmith, integration: blacksmith },
  // Unchanged by #132 (KVM + R2 secret): still on the blocked hosted label until the Owner decides.
  'guest-image-build.yml': { refuse: 'ubuntu-24.04', build: 'ubuntu-24.04' },
  'guest-kvm-probe.yml': { refuse: blacksmith, probe: blacksmith },
  'trusted-admission-controller.yml': { request: macMini },
  'trusted-admission-e2e.yml': { 'timeout-canary': macMini, observe: macMini },
  'trusted-admission-executor.yml': { plan: macMini, suite: blacksmith, collect: macMini },
  'trusted-admission-observe.yml': { verify: macMini },
  'trusted-admission-publish.yml': { publish: sengi },
};

const directory = new URL('../../.github/workflows/', import.meta.url);

function loadWorkflows(): Map<string, Workflow> {
  const files = readdirSync(directory).filter(name => /\.ya?ml$/.test(name)).sort();
  return new Map(files.map(name => [name, parse(readFileSync(new URL(name, directory), 'utf8')) as Workflow]));
}

function selfHosted(runsOn: unknown): boolean {
  const labels = typeof runsOn === 'string' ? [runsOn]
    : Array.isArray(runsOn) ? runsOn
      : runsOn && typeof runsOn === 'object' ? [...('group' in runsOn ? ['group'] : []),
        ...[(runsOn as { labels?: unknown }).labels ?? []].flat()]
        : [];
  return labels.some(label => typeof label === 'string' && /^(?:group|self-hosted|macos|arm64|gogo-shared)$/i.test(label));
}

function triggers(workflow: Workflow): string[] {
  const on = workflow.on;
  if (typeof on === 'string') return [on];
  if (Array.isArray(on)) return on.map(String);
  return Object.keys(on as object);
}

const developGuard = "github.ref == 'refs/heads/develop'";
const trustedRefs = new Set(['${{ github.workflow_sha }}', '${{ github.sha }}']);
// A candidate checkout, or the admission host gate that fetches the candidate and boots it in a guest.
const candidateExpression = /github\.event\.pull_request\.head|github\.head_ref|inputs\.candidate_sha|outputs\.sha\b|tools\/trusted-admission\/gate\.ts/;

// Brain-real checks out the authorized candidate by design; nothing else may be checked out there.
const brainRealRefs = new Set(['${{ github.sha }}', '${{ needs.preflight.outputs.sha }}']);

/** Top-level `&&` operands of a job condition, or null when a top-level `||` could widen it. */
function conjuncts(condition: string): string[] | null {
  const expression = condition.replace(/^\$\{\{([\s\S]*)\}\}$/, '$1').replace(/\s+/g, ' ').trim();
  const parts: string[] = [];
  let depth = 0;
  let quoted = false;
  let start = 0;
  for (let index = 0; index < expression.length; index++) {
    const char = expression[index];
    if (char === "'") quoted = !quoted;
    if (quoted) continue;
    if (char === '(') depth++;
    if (char === ')') depth--;
    if (depth !== 0) continue;
    if (expression.startsWith('||', index)) return null;
    if (expression.startsWith('&&', index)) {
      parts.push(expression.slice(start, index).trim());
      start = index + 2;
      index++;
    }
  }
  parts.push(expression.slice(start).trim());
  return parts;
}

// With a status function a job runs even when the jobs it needs were skipped, so it inherits no guard.
const statusFunction = /\b(?:always|failure|cancelled)\s*\(\s*\)/;

/** The job, or (through success-only `needs`) a job it waits for, carries the develop guard as an `&&` operand. */
function guarded(jobs: Record<string, Job>, name: string, seen = new Set<string>()): boolean {
  if (seen.has(name)) return false;
  seen.add(name);
  const job = jobs[name];
  const condition = typeof job?.if === 'string' ? job.if : undefined;
  if (condition !== undefined && conjuncts(condition)?.includes(developGuard)) return true;
  if (condition !== undefined && statusFunction.test(condition)) return false;
  const needs = [job?.needs ?? []].flat().map(String);
  return needs.some(parent => guarded(jobs, parent, seen));
}

function steps(job: Job): Record<string, unknown>[] {
  return Array.isArray(job.steps) ? job.steps as Record<string, unknown>[] : [];
}

function checkoutSteps(job: Job): Record<string, unknown>[] {
  return steps(job).filter(step => String(step.uses).startsWith('actions/checkout@'));
}

const secretReference = /\bsecrets\s*(?:\.|\[)/i;
const tokenReference = /\bgithub\s*(?:\.\s*token|\[\s*['"]token['"]\s*\])|\b(?:GH_TOKEN|GITHUB_TOKEN)\b/i;

function ciCredentialViolations(workflow: Workflow): string[] {
  const found: string[] = [];
  const contentsRead = { contents: 'read' };
  const env = JSON.stringify(workflow.env ?? {});
  if (secretReference.test(env) || tokenReference.test(env) || env.includes('ADMISSION_APP_PRIVATE_KEY')) {
    found.push('ci.yml: workflow env references credentials');
  }
  if (JSON.stringify(workflow.permissions) !== JSON.stringify(contentsRead)) {
    found.push('ci.yml: workflow permissions must be contents: read');
  }
  for (const [name, job] of Object.entries(workflow.jobs)) {
    const where = `ci.yml#${name}`;
    for (const step of checkoutSteps(job)) {
      if ((step.with as Record<string, unknown> | undefined)?.['persist-credentials'] !== false) {
        found.push(`${where}: checkout must disable persist-credentials`);
      }
    }
    if (!ciCandidateJobs.has(name)) continue;
    if (JSON.stringify(job.permissions ?? workflow.permissions) !== JSON.stringify(contentsRead)) {
      found.push(`${where}: candidate permissions must be contents: read`);
    }
    const jobText = JSON.stringify(job);
    if (tokenReference.test(jobText) ||
        (!selfHosted(job['runs-on']) && (secretReference.test(jobText) || job.environment !== undefined))) {
      found.push(`${where}: candidate job references credentials`);
    }
  }
  return found;
}

/** Every violation of rules (a) and (b) in the given workflows; empty means clean. */
function violations(workflows: Map<string, Workflow>): string[] {
  const found: string[] = [];
  const allowedTriggers = new Set(['pull_request_target', 'workflow_run', 'schedule', 'workflow_dispatch']);
  for (const [file, workflow] of workflows) {
    if (file === 'ci.yml') found.push(...ciCredentialViolations(workflow));
    const on = triggers(workflow);
    for (const [name, job] of Object.entries(workflow.jobs)) {
      const where = `${file}#${name}`;
      const runsOn = job['runs-on'];
      const text = JSON.stringify(job);
      if (JSON.stringify(runsOn ?? '').includes('${{')) found.push(`${where}: runs-on must be static`);
      const appKey = text.includes('ADMISSION_APP_PRIVATE_KEY') || JSON.stringify(job.environment ?? '').includes('trusted-admission');
      if (appKey && (selfHosted(runsOn) || ![blacksmith, sengi].includes(String(runsOn)))) {
        found.push(`${where}: App key job must run on an ephemeral Sengi/Blacksmith VM`);
      }
      if (!selfHosted(runsOn)) continue;
      // Named exception, exact runner only: candidate references are allowed; every other rule still applies.
      const brainReal = file === 'brain-real.yml' && name === 'brain-real' && JSON.stringify(runsOn) === JSON.stringify(brainRealRunner);
      // Named exception (Owner 2026-11-25, TEMPORARY): see `ciPoolJobs`. Secrets/environment/App key still checked.
      const ciPool = file === 'ci.yml' && (ciPoolJobs as readonly string[]).includes(name)
        && JSON.stringify(runsOn) === JSON.stringify(macMini);
      const foreign = on.filter(trigger => !allowedTriggers.has(trigger));
      if (!ciPool && foreign.length) found.push(`${where}: self-hosted in a workflow whose YAML a branch controls (${foreign.join(', ')})`);
      if (!ciPool && (on.includes('workflow_dispatch') || on.includes('pull_request_target')) && !guarded(workflow.jobs, name)) {
        found.push(`${where}: self-hosted job without a develop guard`);
      }
      if (secretReference.test(text) || /"environment"/.test(text)) found.push(`${where}: self-hosted job reads secrets or an environment`);
      if (!brainReal && !ciPool && candidateExpression.test(text)) found.push(`${where}: self-hosted job references candidate code`);
      for (const step of steps(job)) {
        if (typeof step.uses !== 'string' || !step.uses.startsWith('actions/checkout@')) continue;
        const ref = (step.with as { ref?: unknown } | undefined)?.ref;
        const allowed = brainReal ? brainRealRefs : ciPool ? new Set([ciCandidateRef]) : trustedRefs;
        if (typeof ref !== 'string' || !allowed.has(ref)) {
          found.push(`${where}: self-hosted checkout of ${typeof ref === 'string' ? ref : JSON.stringify(ref ?? 'the default ref')}`);
        }
      }
    }
  }
  return found;
}

void test('#132 every job runs on its decided runner', () => {
  const workflows = loadWorkflows();
  assert.deepEqual([...workflows.keys()], Object.keys(expected));
  for (const [file, workflow] of workflows) {
    const actual = Object.fromEntries(Object.entries(workflow.jobs).map(([name, job]) => [name, job['runs-on']]));
    assert.deepEqual(actual, expected[file], file);
  }
});

// The exact condition of every self-hosted job that has one (whitespace folded), so a widened guard is a diff here.
const expectedConditions: Record<string, string> = {
  // ci.yml pool jobs (Owner 2026-11-25, TEMPORARY): no develop guard by design; listed so a change is a diff here.
  'ci.yml#scope': '',
  'ci.yml#v2': "${{ !cancelled() && (needs.scope.result != 'success' || needs.scope.outputs.v2 != 'false') }}",
  'ci.yml#integration-suite': "${{ !cancelled() && needs.scope.result == 'success' && needs.scope.outputs.integration_matrix_pool != '' }}",
  'brain-real.yml#brain-real': "github.ref == 'refs/heads/develop' && github.ref_protected && " +
    "needs.preflight.outputs.attempt == github.run_attempt && ((needs.preflight.outputs.operation == 'real' && " +
    "needs.preflight.outputs.authorization == 'granted' && needs.preflight.outputs.contract == 'legacy') || " +
    "needs.preflight.outputs.operation == 'cleanup')",
  'trusted-admission-controller.yml#request': "github.ref == 'refs/heads/develop' && " +
    "(github.event_name == 'workflow_dispatch' || (github.event_name == 'pull_request_target' && " +
    "github.event.pull_request.draft == false && (github.event.action != 'edited' || github.event.changes.base)))",
  'trusted-admission-e2e.yml#timeout-canary': "github.ref == 'refs/heads/develop' && inputs.scenario == 'timeout'",
  'trusted-admission-e2e.yml#observe': "always() && github.ref == 'refs/heads/develop'",
  'trusted-admission-executor.yml#plan': "github.event.workflow_run.conclusion == 'success' && " +
    "github.ref == 'refs/heads/develop' && github.run_attempt == '1' && " +
    "startsWith(github.event.workflow_run.display_title, 'admission-request/')",
  'trusted-admission-executor.yml#collect': '',
  'trusted-admission-observe.yml#verify': "github.event.workflow_run.conclusion == 'success' && " +
    "github.ref == 'refs/heads/develop' && github.event.workflow_run.display_title != 'Trusted admission executor skipped'",
};

void test('#132 F-03 every self-hosted job keeps its exact condition', () => {
  const actual: Record<string, string> = {};
  for (const [file, workflow] of loadWorkflows()) {
    for (const [name, job] of Object.entries(workflow.jobs)) {
      if (selfHosted(job['runs-on'])) actual[`${file}#${name}`] = typeof job.if === 'string' ? job.if.replace(/\s+/g, ' ').trim() : '';
    }
  }
  assert.deepEqual(actual, expectedConditions);
});

void test('#132 F-03 brain-real keeps control and candidate checkouts in their own paths', () => {
  const job = loadWorkflows().get('brain-real.yml')?.jobs['brain-real'];
  assert.ok(job);
  const checkouts = steps(job).filter(step => String(step.uses).startsWith('actions/checkout@'));
  assert.deepEqual(checkouts.map(step => {
    const inputs = step.with as Record<string, unknown> | undefined;
    return { ref: inputs?.ref, path: inputs?.path, if: step.if };
  }), [
    { ref: '${{ github.sha }}', path: 'control', if: undefined },
    { ref: '${{ needs.preflight.outputs.sha }}', path: 'candidate', if: "needs.preflight.outputs.operation == 'real'" },
  ]);
});

void test('#132 no self-hosted job runs candidate code or sees the App key', () => {
  assert.deepEqual(violations(loadWorkflows()), []);
});

void test('#132 the invariant catches each forbidden placement', () => {
  const mutate = (file: string, change: (workflow: Workflow) => void) => {
    const workflows = loadWorkflows();
    change(workflows.get(file) as Workflow);
    return violations(workflows);
  };
  // The ci.yml pool exception (Owner 2026-11-25) is exact: job name, runner and checkout ref; it never lifts
  // the App key, secrets or environment rules.
  const linux = mutate('ci.yml', workflow => { (workflow.jobs['integration-suite-linux'] as Job)['runs-on'] = macMini; });
  assert.ok(linux.some(line => line.startsWith('ci.yml#integration-suite-linux: self-hosted in a workflow whose YAML a branch controls')), linux.join('\n'));
  assert.ok(linux.includes('ci.yml#integration-suite-linux: self-hosted job references candidate code'), linux.join('\n'));
  const v2 = mutate('ci.yml', workflow => { (workflow.jobs.v2 as Job)['runs-on'] = ['self-hosted', 'macOS']; });
  assert.ok(v2.some(line => line.startsWith('ci.yml#v2: self-hosted job references candidate code')), v2.join('\n'));
  const brainGroup = mutate('ci.yml', workflow => { (workflow.jobs.scope as Job)['runs-on'] = brainRealRunner; });
  assert.ok(brainGroup.some(line => line.startsWith('ci.yml#scope: self-hosted in a workflow whose YAML a branch controls')), brainGroup.join('\n'));
  const added = mutate('ci.yml', workflow => { workflow.jobs.extra = { 'runs-on': macMini, steps: [{ run: 'true' }] }; });
  assert.deepEqual(added, ['ci.yml#extra: self-hosted in a workflow whose YAML a branch controls (pull_request, push)',
    'ci.yml#extra: self-hosted job without a develop guard']);
  const poolSecret = mutate('ci.yml', workflow => { (workflow.jobs.v2 as Job).env = { K: '${{ secrets.K }}' }; });
  assert.deepEqual(poolSecret, ['ci.yml#v2: self-hosted job reads secrets or an environment']);
  const poolEnvironment = mutate('ci.yml', workflow => { (workflow.jobs['integration-suite'] as Job).environment = 'trusted-admission'; });
  assert.deepEqual(poolEnvironment, ['ci.yml#integration-suite: App key job must run on an ephemeral Sengi/Blacksmith VM',
    'ci.yml#integration-suite: self-hosted job reads secrets or an environment']);
  const poolKey = mutate('ci.yml', workflow => { (workflow.jobs.scope as Job).env = { ADMISSION_APP_PRIVATE_KEY: 'x' }; });
  assert.deepEqual(poolKey, ['ci.yml#scope: App key job must run on an ephemeral Sengi/Blacksmith VM']);
  const poolCheckout = mutate('ci.yml', workflow => {
    const step = steps(workflow.jobs.v2 as Job).find(entry => String(entry.uses).startsWith('actions/checkout@'));
    (step?.with as Record<string, unknown>).ref = '${{ github.head_ref }}';
  });
  assert.deepEqual(poolCheckout, ['ci.yml#v2: self-hosted checkout of ${{ github.head_ref }}']);
  // The same jobs in any other PR-triggered workflow file get no exception.
  const copied = loadWorkflows();
  copied.set('ci-copy.yml', structuredClone(copied.get('ci.yml') as Workflow));
  const copy = violations(copied).filter(line => line.startsWith('ci-copy.yml#'));
  for (const name of ciPoolJobs) {
    assert.ok(copy.some(line => line.startsWith(`ci-copy.yml#${name}: self-hosted in a workflow whose YAML a branch controls`)), copy.join('\n'));
  }
  const publish = mutate('trusted-admission-publish.yml', workflow => { (workflow.jobs.publish as Job)['runs-on'] = macMini; });
  assert.ok(publish.includes('trusted-admission-publish.yml#publish: App key job must run on an ephemeral Sengi/Blacksmith VM'));
  assert.ok(publish.includes('trusted-admission-publish.yml#publish: self-hosted job reads secrets or an environment'));
  const hosted = mutate('trusted-admission-publish.yml', workflow => { (workflow.jobs.publish as Job)['runs-on'] = 'ubuntu-24.04'; });
  assert.deepEqual(hosted, ['trusted-admission-publish.yml#publish: App key job must run on an ephemeral Sengi/Blacksmith VM']);
  const checkout = mutate('trusted-admission-observe.yml', workflow => {
    const step = steps(workflow.jobs.verify as Job).find(entry => String(entry.uses).startsWith('actions/checkout@'));
    (step?.with as Record<string, unknown>).ref = '${{ github.event.workflow_run.head_sha }}';
  });
  assert.deepEqual(checkout, ['trusted-admission-observe.yml#verify: self-hosted checkout of ${{ github.event.workflow_run.head_sha }}']);
  const unguarded = mutate('trusted-admission-controller.yml', workflow => { delete (workflow.jobs.request as Job).if; });
  assert.deepEqual(unguarded, ['trusted-admission-controller.yml#request: self-hosted job without a develop guard']);
  const suite = mutate('trusted-admission-executor.yml', workflow => { (workflow.jobs.suite as Job)['runs-on'] = macMini; });
  assert.deepEqual(suite, ['trusted-admission-executor.yml#suite: self-hosted job references candidate code']);
  // F-03: a widened, negated or merely mentioned guard is no guard; neither is a parent's behind always().
  for (const condition of [
    "github.ref == 'refs/heads/develop' || true",
    "true || github.ref == 'refs/heads/develop'",
    "!(github.ref == 'refs/heads/develop')",
    "github.ref != 'refs/heads/develop' && contains('github.ref == ''refs/heads/develop''', 'x')",
    "${{ github.ref == 'refs/heads/develop' || github.event_name == 'workflow_dispatch' }}",
  ]) {
    const widened = mutate('trusted-admission-controller.yml', workflow => { (workflow.jobs.request as Job).if = condition; });
    assert.deepEqual(widened, ['trusted-admission-controller.yml#request: self-hosted job without a develop guard'], condition);
  }
  assert.deepEqual(mutate('trusted-admission-controller.yml', workflow => {
    (workflow.jobs.request as Job).if = "${{ github.ref == 'refs/heads/develop' && github.run_attempt == '1' }}";
  }), []);
  const orphan = mutate('trusted-admission-e2e.yml', workflow => {
    (workflow.jobs.observe as Job).if = 'always()';
    (workflow.jobs.observe as Job).needs = 'timeout-canary';
  });
  assert.deepEqual(orphan, ['trusted-admission-e2e.yml#observe: self-hosted job without a develop guard']);
  assert.deepEqual(mutate('trusted-admission-e2e.yml', workflow => { delete (workflow.jobs.observe as Job).if; }), []);
  // The brain-real exception covers candidate references only.
  const brainOn = mutate('brain-real.yml', workflow => { (workflow.on as Record<string, unknown>).pull_request = null; });
  assert.ok(brainOn.includes('brain-real.yml#brain-real: self-hosted in a workflow whose YAML a branch controls (pull_request)'), brainOn.join('\n'));
  const brainCheckout = mutate('brain-real.yml', workflow => {
    const step = steps(workflow.jobs['brain-real'] as Job).find(entry => String(entry.uses).startsWith('actions/checkout@'));
    (step?.with as Record<string, unknown>).ref = '${{ inputs.candidate_sha }}';
  });
  assert.deepEqual(brainCheckout, ['brain-real.yml#brain-real: self-hosted checkout of ${{ inputs.candidate_sha }}']);
  const brainGuard = mutate('brain-real.yml', workflow => { (workflow.jobs['brain-real'] as Job).if = 'always()'; });
  assert.deepEqual(brainGuard, ['brain-real.yml#brain-real: self-hosted job without a develop guard']);
  const brainSecret = mutate('brain-real.yml', workflow => { (workflow.jobs['brain-real'] as Job).env = { K: '${{ secrets.K }}' }; });
  assert.deepEqual(brainSecret, ['brain-real.yml#brain-real: self-hosted job reads secrets or an environment']);
  const brain = mutate('brain-real.yml', workflow => { (workflow.jobs['brain-real'] as Job)['runs-on'] = macMini; });
  assert.ok(brain.some(line => line === 'brain-real.yml#brain-real: self-hosted job references candidate code'), brain.join('\n'));
  const dynamic = mutate('trusted-admission-observe.yml', workflow => { (workflow.jobs.verify as Job)['runs-on'] = '${{ inputs.runner }}'; });
  assert.deepEqual(dynamic, ['trusted-admission-observe.yml#verify: runs-on must be static']);
});

void test('#132 self-hosted detection covers group, label list and inline label forms', () => {
  assert.ok(selfHosted(macMini));
  assert.ok(selfHosted({ group: 'anything' }));
  assert.ok(selfHosted(['self-hosted', 'linux']));
  assert.ok(selfHosted('self-hosted'));
  assert.ok(selfHosted({ labels: ['macOS'] }));
  assert.ok(!selfHosted(blacksmith));
  assert.ok(!selfHosted(sengi));
  assert.ok(!selfHosted('ubuntu-24.04'));
});

void test('#132 ci.yml pool jobs check Docker before using it and the Linux job mirrors the pool steps', () => {
  const jobs = loadWorkflows().get('ci.yml')?.jobs ?? assert.fail('ci.yml missing');
  const names = (job: Job) => steps(job).map(step => String(step.name ?? step.uses));
  for (const name of ['v2', 'integration-suite']) {
    const list = names(jobs[name] as Job);
    const check = list.indexOf('Check Docker on the runner');
    assert.equal(check, 1, `${name}: Docker check right after checkout`);
    const firstDocker = steps(jobs[name] as Job).findIndex(step => /\bdocker run\b|npm run|npm ci|find-ci-receipt/.test((typeof step.run === 'string' ? step.run : '')) && step.name !== 'Check Docker on the runner');
    assert.ok(firstDocker > check, `${name}: Docker check precedes the first Docker use`);
  }
  const check = steps(jobs.v2 as Job).find(step => step.name === 'Check Docker on the runner');
  assert.match(String(check?.run), /docker info/);
  assert.match(String(check?.run), /exit 1/);
  // The macOS-only env exports leave Blacksmith unchanged.
  assert.match(String(check?.run), /if \[\[ "\$RUNNER_OS" == macOS \]\]; then[\s\S]*GITHUB_ENV[\s\S]*fi/);
  assert.deepEqual(names(jobs.v2 as Job).slice(0, 4),
    ['actions/checkout@v4', 'Check Docker on the runner', 'Check Docker workspace binds', 'Read protected receipt result']);
  const pool = jobs['integration-suite'] as Job;
  const linux = jobs['integration-suite-linux'] as Job;
  assert.deepEqual(linux.steps, pool.steps);
  assert.deepEqual(linux.permissions, pool.permissions);
  assert.deepEqual(linux.env, pool.env);
  assert.equal(linux['timeout-minutes'], pool['timeout-minutes']);
  assert.deepEqual(jobs.integration?.needs, ['scope', 'receipts', 'integration-suite', 'integration-suite-linux']);
  assert.equal(jobs.integration?.if, '${{ always() }}');
});

void test('#135 candidate jobs consume only the result of protected receipt lookup', () => {
  const workflow = loadWorkflows().get('ci.yml') ?? assert.fail('ci.yml missing');
  const assertProtectedCheckout = (job: Job) => {
    assert.equal(job['runs-on'], blacksmith);
    assert.deepEqual(job.permissions, { actions: 'read', contents: 'read' });
    assert.deepEqual(checkoutSteps(job).map(step => step.with), [{ ref: ciProtectedRef, 'persist-credentials': false }]);
    assert.equal(steps(job).filter(step => tokenReference.test(JSON.stringify(step))).length, 1);
  };
  const lookup = workflow.jobs.receipts ?? assert.fail('protected receipt job missing');
  assertProtectedCheckout(lookup);
  assertProtectedCheckout(workflow.jobs.integration as Job);
  const lookupStep = steps(lookup).find(step => step.id === 'lookup');
  assert.match(String(lookupStep?.run), /import \{ findCiReceipt \} from '\.\/tools\/find-ci-receipt\.ts'/);
  assert.deepEqual(lookup.outputs, { reused: '${{ steps.lookup.outputs.reused }}' });
  for (const name of ['v2', 'integration-suite', 'integration-suite-linux']) {
    const job = workflow.jobs[name] as Job;
    assert.deepEqual(job.needs, ['scope', 'receipts']);
    const consumption = steps(job).find(step => step.id === 'receipt');
    const slot = name === 'v2' ? '.v2' : '[matrix.name]';
    assert.deepEqual(consumption?.env, { REUSED: `\${{ fromJSON(needs.receipts.outputs.reused || '{}')${slot} || 'false' }}` });
    assert.equal(consumption?.run, 'printf \'reused=%s\\n\' "$REUSED" >> "$GITHUB_OUTPUT"');
    assert.doesNotMatch(JSON.stringify(job), /find-ci-receipt/);
  }
  for (const job of [lookup, workflow.jobs.integration as Job]) {
    for (const ref of [ciCandidateRef, 'refs/heads/develop']) {
      const mutant = structuredClone(job);
      (checkoutSteps(mutant)[0]?.with as Record<string, unknown>).ref = ref;
      assert.throws(() => assertProtectedCheckout(mutant), { code: 'ERR_ASSERTION' });
    }
  }
});

void test('#135 Node and npm cache stay inside each runner job temp directory', t => {
  const jobs = loadWorkflows().get('ci.yml')?.jobs ?? assert.fail('ci.yml missing');
  const scopeSetup = steps(jobs.scope as Job).find(step => step.name === 'Set up job-local Node');
  assert.equal(typeof scopeSetup?.run, 'string', 'scope must use job-local Node setup');
  const script = String(scopeSetup?.run);
  for (const name of ciCandidateJobs) {
    const jobSteps = steps(jobs[name] as Job);
    assert.ok(jobSteps.every(step => !String(step.uses).startsWith('actions/setup-node@')), name);
    if (name.startsWith('integration-suite')) {
      const setup = jobSteps.findIndex(step => step.run === script);
      const install = jobSteps.findIndex(step => step.name === 'Install integration dependencies');
      assert.ok(setup >= 0 && install > setup, name);
    }
  }

  const directory = mkdtempSync(join(tmpdir(), 'node-cache-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const tools = join(directory, 'bin');
  const sharedCache = join(directory, 'shared-cache');
  mkdirSync(tools);
  mkdirSync(sharedCache);
  // Replace network and unpack commands. The actual shell still creates the directories and exports the paths.
  for (const tool of ['curl', 'shasum', 'tar']) writeFileSync(join(tools, tool), '#!/bin/sh\nexit 0\n', { mode: 0o700 });
  const assertIsolated = (setup: string, runnerOS: string, runnerArch: string) => {
    const temp = mkdtempSync(join(directory, 'runner-temp-'));
    const githubPath = join(temp, 'github-path');
    const githubEnv = join(temp, 'github-env');
    const result = spawnSync('bash', ['-eo', 'pipefail', '-c', setup], {
      encoding: 'utf8',
      env: { PATH: `${tools}:${process.env.PATH}`, RUNNER_TEMP: temp, RUNNER_TOOL_CACHE: sharedCache,
        RUNNER_OS: runnerOS, RUNNER_ARCH: runnerArch, GITHUB_PATH: githubPath, GITHUB_ENV: githubEnv },
    });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    const nodeDir = readdirSync(temp).find(entry => entry.startsWith('node.'));
    assert.ok(nodeDir, 'Node directory must be job-local');
    assert.equal(readFileSync(githubPath, 'utf8'), `${join(temp, nodeDir, 'bin')}\n`);
    assert.equal(readFileSync(githubEnv, 'utf8'), `npm_config_cache=${join(temp, nodeDir, 'npm-cache')}\n`);
    assert.deepEqual(readdirSync(sharedCache), []);
  };
  assertIsolated(script, 'macOS', 'ARM64');
  assertIsolated(script, 'Linux', 'X64');
  assert.throws(() => assertIsolated(script.replace('node_dir=$(mktemp -d "$RUNNER_TEMP/node.XXXXXX")',
    'node_dir="$RUNNER_TOOL_CACHE"'), 'macOS', 'ARM64'), /Node directory must be job-local/);
  assert.throws(() => assertIsolated(script.replace('"$node_dir" >> "$GITHUB_ENV"',
    '"$RUNNER_TOOL_CACHE" >> "$GITHUB_ENV"'), 'macOS', 'ARM64'), /npm_config_cache/);
});

void test('#135 candidate credentials guard rejects inherited env, widened permissions and persisted checkout tokens', () => {
  const workflow = loadWorkflows().get('ci.yml') ?? assert.fail('ci.yml missing');
  assert.deepEqual(ciCredentialViolations(workflow), []);
  const mutants: [string, (copy: Workflow) => void][] = [
    ['ci.yml: workflow env references credentials', copy => { copy.env = { K: '${{ secrets.K }}' }; }],
    ['ci.yml: workflow env references credentials', copy => { copy.env = { K: '${{ github.token }}' }; }],
    ['ci.yml: workflow permissions must be contents: read', copy => {
      copy.permissions = { contents: 'read', 'id-token': 'write' };
    }],
    ['ci.yml#v2: candidate job references credentials', copy => { (copy.jobs.v2 as Job).env = { GH_TOKEN: '${{ github.token }}' }; }],
    ['ci.yml#v2: candidate permissions must be contents: read', copy => {
      (copy.jobs.v2 as Job).permissions = { contents: 'read', 'id-token': 'write' };
    }],
    ['ci.yml#integration-suite-linux: candidate permissions must be contents: read', copy => {
      (copy.jobs['integration-suite-linux'] as Job).permissions = { contents: 'read', actions: 'read' };
    }],
    ['ci.yml#v2: checkout must disable persist-credentials', copy => {
      delete (checkoutSteps(copy.jobs.v2 as Job)[0]?.with as Record<string, unknown>)['persist-credentials'];
    }],
  ];
  for (const [expectedViolation, edit] of mutants) {
    const copy = structuredClone(workflow);
    edit(copy);
    assert.ok(violations(new Map([['ci.yml', copy]])).includes(expectedViolation), expectedViolation);
  }
});

void test('#132 ci.yml cancels a superseded PR run but never a push or dispatch run', () => {
  const workflow = loadWorkflows().get('ci.yml') as Workflow & { concurrency?: Record<string, unknown> };
  assert.deepEqual(workflow.concurrency, {
    group: "ci-${{ github.event_name == 'pull_request' && format('pr-{0}', github.event.pull_request.number) || github.run_id }}",
    'cancel-in-progress': "${{ github.event_name == 'pull_request' }}",
  });
});

void test('#132 the Docker check fails clearly without a daemon and exports the endpoint only on macOS', t => {
  const jobs = loadWorkflows().get('ci.yml')?.jobs ?? assert.fail('ci.yml missing');
  const script = String(steps(jobs['integration-suite'] as Job).find(step => step.name === 'Check Docker on the runner')?.run);
  const directory = mkdtempSync(join(tmpdir(), 'docker-check-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  // A fake CLI: DAEMON=down fails version/info; context inspect prints the Colima socket.
  writeFileSync(join(directory, 'docker'), '#!/bin/sh\ncase "$1" in\n' +
    '  version|info) test "$DAEMON" = up && echo "$1 ok" ;;\n' +
    '  context) case "$2" in show) echo colima ;; ls) echo colima ;; *) echo unix:///Users/runner/.colima/default/docker.sock ;; esac ;;\n' +
    'esac\n', { mode: 0o700 });
  // PATH holds only the fake CLI (or nothing), so a real host Docker never leaks in; the script needs builtins only.
  const empty = mkdtempSync(join(tmpdir(), 'docker-check-empty-'));
  t.after(() => rmSync(empty, { recursive: true, force: true }));
  const run = (env: Record<string, string>, withDocker = true) => {
    const githubEnv = join(empty, `env-${Math.random()}`);
    writeFileSync(githubEnv, '');
    const result = spawnSync('/bin/bash', ['-ec', script], { encoding: 'utf8', env: {
      PATH: withDocker ? directory : join(empty, 'none'), GITHUB_ENV: githubEnv,
      RUNNER_NAME: 'r', RUNNER_ARCH: 'ARM64', ...env } });
    assert.ifError(result.error);
    return { status: result.status, out: result.stdout, exported: readFileSync(githubEnv, 'utf8') };
  };
  const missing = run({ RUNNER_OS: 'macOS', DAEMON: 'up' }, false);
  assert.notEqual(missing.status, 0);
  assert.match(missing.out, /::error::Docker CLI not found/);
  const down = run({ RUNNER_OS: 'macOS', DAEMON: 'down' });
  assert.notEqual(down.status, 0);
  assert.match(down.out, /::error::Docker daemon unreachable/);
  assert.equal(down.exported, '');
  const linux = run({ RUNNER_OS: 'Linux', DAEMON: 'up' });
  assert.equal(linux.status, 0, linux.out);
  assert.equal(linux.exported, '');
  const mac = run({ RUNNER_OS: 'macOS', DAEMON: 'up' });
  assert.equal(mac.status, 0, mac.out);
  assert.equal(mac.exported, 'DOCKER_HOST=unix:///Users/runner/.colima/default/docker.sock\n' +
    'TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE=/var/run/docker.sock\nTESTCONTAINERS_HOST_OVERRIDE=127.0.0.1\n');
  const preset = run({ RUNNER_OS: 'macOS', DAEMON: 'up', DOCKER_HOST: 'unix:///tmp/d.sock' });
  assert.match(preset.exported, /^DOCKER_HOST=unix:\/\/\/tmp\/d\.sock\n/);
  assert.notEqual(run({ RUNNER_OS: 'macOS', DAEMON: 'up', DOCKER_HOST: 'tcp://1.2.3.4:2375' }).status, 0);
});

void test('#135 pool jobs never install globally into the shared runner tool cache', () => {
  // Two pool runners on one machine share ~/.runner-tool-cache; a global `npm install -g` raced between jobs
  // (CI #135, npm ENOTEMPTY). A pool job may install a CLI only into its own --prefix.
  const workflows = loadWorkflows();
  let checked = 0;
  for (const [file, workflow] of workflows) {
    for (const [name, job] of Object.entries(workflow.jobs ?? {})) {
      if (!selfHosted((job as { 'runs-on'?: unknown })['runs-on'])) continue;
      for (const step of (job as { steps?: { run?: string }[] }).steps ?? []) {
        for (const line of (step.run ?? '').split('\n')) {
          if (!/\bnpm\s+(?:install|i)\b/.test(line) || !/(?:^|\s)(?:-g|--global)\b/.test(line)) continue;
          checked++;
          assert.match(line, /--prefix\s+"\$RUNNER_TEMP\//, `${file}#${name}: global npm install outside a job prefix: ${line.trim()}`);
        }
      }
    }
  }
  assert.ok(checked >= 1, 'the pool integration job installs npm into a job prefix');
});
