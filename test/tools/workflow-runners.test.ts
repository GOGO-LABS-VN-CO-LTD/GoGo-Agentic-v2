import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { parse } from 'yaml';

// Issue #132 runner rules:
// (a) candidate CI stays on ephemeral runners (Owner 2026-11-22, restored 2026-11-27);
// (b) the App key (`ADMISSION_APP_PRIVATE_KEY`, environment `trusted-admission`) may only reach ephemeral GitHub-hosted/Sengi VMs;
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
// TA-HOST-132 (Owner 2026-11-27): the trusted admission control plane runs only in its own runner group, which the
// Owner restricts to GoGo-Agentic-v2 and these develop workflows; candidate CI never reaches it.
const adminControl = { group: 'gogo-admission-control', labels: ['self-hosted', 'macOS', 'ARM64', 'gogo-shared'] };
const blacksmith = 'blacksmith-4vcpu-ubuntu-2604';
const sengi = 'sengi-basic-2-ubuntu-2404';
const githubHosted = 'ubuntu-24.04';
const v2Runner = "${{ vars.V2_RUNNER == 'blacksmith-4vcpu-ubuntu-2604' && 'blacksmith-4vcpu-ubuntu-2604' || 'ubuntu-24.04' }}";
// Owner design (R03-SEC-01b): the brain-real job checks out an authorized candidate on its own guarded group.
const brainRealRunner = { group: 'brain-real', labels: ['self-hosted', 'macOS', 'ARM64'] };

const ciCandidateJobs = new Set(['scope', 'v2-shards', 'integration-suite-linux']);
const ciCandidateRef = '${{ github.event.pull_request.head.sha || github.sha }}';
const ciProtectedRef = "${{ (github.base_ref == 'develop' || github.base_ref == 'master') && github.event.pull_request.base.sha || " +
  "(github.ref == 'refs/heads/develop' || github.ref == 'refs/heads/master') && github.sha || 'refs/heads/develop' }}";

const expected: Record<string, Record<string, unknown>> = {
  // #143-a: KVM guest measurement, dispatch from develop only; pull requests only compile without privileges.
  'brain-dispatch-window.yml': { compile: v2Runner, refuse: v2Runner, measure: v2Runner },
  'brain-real.yml': { preflight: v2Runner, 'brain-real': brainRealRunner },
  'ci-guest-like.yml': { 'guest-like': v2Runner },
  'ci.yml': { 'guest-like': undefined, 'admitted-tree': v2Runner, scope: v2Runner, receipts: v2Runner, 'v2-shards': v2Runner, v2: v2Runner,
    'integration-suite-linux': v2Runner, integration: v2Runner },
  // Unchanged by #132 (KVM + R2 secret): still on the blocked hosted label until the Owner decides.
  'guest-image-build.yml': { refuse: 'ubuntu-24.04', build: 'ubuntu-24.04' },
  'guest-kvm-probe.yml': { refuse: v2Runner, probe: v2Runner },
  'integration-one.yml': { run: v2Runner },
  'trusted-admission-controller.yml': { request: adminControl },
  'trusted-admission-e2e.yml': { 'timeout-canary': adminControl, observe: adminControl },
  'trusted-admission-executor.yml': { plan: adminControl, suite: v2Runner, collect: adminControl },
  'trusted-admission-master-signal.yml': { signal: githubHosted },
  'trusted-admission-observe.yml': { verify: adminControl },
  'trusted-admission-publish.yml': { publish: githubHosted, 'report-sweep-failure': githubHosted },
  'trusted-admission-watchdog.yml': { recover: githubHosted },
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
    if (tokenReference.test(jobText) || secretReference.test(jobText) || job.environment !== undefined) {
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
      const allowedSelector = runsOn === v2Runner && expected[file]?.[name] === v2Runner;
      if (JSON.stringify(runsOn ?? '').includes('${{') && !allowedSelector) {
        found.push(`${where}: runs-on must be static or use the approved V2_RUNNER selector on an allowed job`);
      }
      const appKey = text.includes('ADMISSION_APP_PRIVATE_KEY') || JSON.stringify(job.environment ?? '').includes('trusted-admission');
      if (appKey && runsOn !== githubHosted && runsOn !== sengi) {
        found.push(`${where}: App key job must run on an ephemeral GitHub-hosted/Sengi VM, never Blacksmith or self-hosted`);
      }
      if (!selfHosted(runsOn)) continue;
      // Named exception, exact runner only: candidate references are allowed; every other rule still applies.
      const brainReal = file === 'brain-real.yml' && name === 'brain-real' && JSON.stringify(runsOn) === JSON.stringify(brainRealRunner);
      const foreign = on.filter(trigger => !allowedTriggers.has(trigger));
      if (foreign.length) found.push(`${where}: self-hosted in a workflow whose YAML a branch controls (${foreign.join(', ')})`);
      if ((on.includes('workflow_dispatch') || on.includes('pull_request_target')) && !guarded(workflow.jobs, name)) {
        found.push(`${where}: self-hosted job without a develop guard`);
      }
      if (secretReference.test(text) || /"environment"/.test(text)) found.push(`${where}: self-hosted job reads secrets or an environment`);
      if (!brainReal && candidateExpression.test(text)) found.push(`${where}: self-hosted job references candidate code`);
      for (const step of steps(job)) {
        if (typeof step.uses !== 'string' || !step.uses.startsWith('actions/checkout@')) continue;
        const ref = (step.with as { ref?: unknown } | undefined)?.ref;
        const allowed = brainReal ? brainRealRefs : trustedRefs;
        if (typeof ref !== 'string' || !allowed.has(ref)) {
          found.push(`${where}: self-hosted checkout of ${typeof ref === 'string' ? ref : JSON.stringify(ref ?? 'the default ref')}`);
        }
      }
    }
  }
  return found;
}

void test('#478 exactly 16 jobs use the V2_RUNNER selector and none pin Blacksmith', () => {
  const runners = [...loadWorkflows().values()].flatMap(workflow => Object.values(workflow.jobs).map(job => job['runs-on']));
  assert.equal(runners.filter(runner => runner === blacksmith).length, 0, 'jobs still pinned to Blacksmith');
  assert.equal(runners.filter(runner => runner === v2Runner).length, 16);
});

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
  const ci = loadWorkflows().get('ci.yml') ?? assert.fail('ci.yml missing');
  for (const name of Object.keys(ci.jobs)) {
    const where = `ci.yml#${name}`;
    const pool = mutate('ci.yml', workflow => { (workflow.jobs[name] as Job)['runs-on'] = macMini; });
    assert.ok(pool.includes(`${where}: self-hosted in a workflow whose YAML a branch controls (pull_request, push)`));
    if (ciCandidateJobs.has(name)) {
      assert.ok(pool.includes(`${where}: self-hosted job references candidate code`));
      assert.ok(pool.includes(`${where}: self-hosted checkout of ${ciCandidateRef}`));
    }
  }
  const v2 = mutate('ci.yml', workflow => { (workflow.jobs['v2-shards'] as Job)['runs-on'] = ['self-hosted', 'macOS']; });
  assert.ok(v2.includes('ci.yml#v2-shards: self-hosted job references candidate code'));
  const brainGroup = mutate('ci.yml', workflow => { (workflow.jobs.scope as Job)['runs-on'] = brainRealRunner; });
  assert.ok(brainGroup.includes('ci.yml#scope: self-hosted job references candidate code'));
  const added = mutate('ci.yml', workflow => { workflow.jobs.extra = { 'runs-on': macMini, steps: [{ run: 'true' }] }; });
  assert.deepEqual(added, ['ci.yml#extra: self-hosted in a workflow whose YAML a branch controls (pull_request, push)',
    'ci.yml#extra: self-hosted job without a develop guard']);
  const publish = mutate('trusted-admission-publish.yml', workflow => { (workflow.jobs.publish as Job)['runs-on'] = macMini; });
  assert.ok(publish.includes('trusted-admission-publish.yml#publish: App key job must run on an ephemeral GitHub-hosted/Sengi VM, never Blacksmith or self-hosted'));
  assert.ok(publish.includes('trusted-admission-publish.yml#publish: self-hosted job reads secrets or an environment'));
  const publishOnBlacksmith = mutate('trusted-admission-publish.yml', workflow => { (workflow.jobs.publish as Job)['runs-on'] = blacksmith; });
  assert.deepEqual(publishOnBlacksmith, [
    'trusted-admission-publish.yml#publish: App key job must run on an ephemeral GitHub-hosted/Sengi VM, never Blacksmith or self-hosted',
  ]);
  const publishOnSengi = mutate('trusted-admission-publish.yml', workflow => { (workflow.jobs.publish as Job)['runs-on'] = sengi; });
  assert.deepEqual(publishOnSengi, []);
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
  const selectorError = 'runs-on must be static or use the approved V2_RUNNER selector on an allowed job';
  assert.deepEqual(dynamic, [`trusted-admission-observe.yml#verify: ${selectorError}`]);
  const misplaced = mutate('guest-image-build.yml', workflow => { (workflow.jobs.build as Job)['runs-on'] = v2Runner; });
  assert.deepEqual(misplaced, [`guest-image-build.yml#build: ${selectorError}`]);
  const unbounded = mutate('ci.yml', workflow => { (workflow.jobs.scope as Job)['runs-on'] = '${{ vars.V2_RUNNER }}'; });
  assert.deepEqual(unbounded, [`ci.yml#scope: ${selectorError}`]);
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

void test('#132 candidate CI checks Docker before running its gates', () => {
  const jobs = loadWorkflows().get('ci.yml')?.jobs ?? assert.fail('ci.yml missing');
  const names = (job: Job) => steps(job).map(step => String(step.name ?? step.uses));
  for (const name of ['v2-shards', 'integration-suite-linux']) {
    const list = names(jobs[name] as Job);
    const check = list.indexOf('Check Docker on the runner');
    assert.equal(check, 1, `${name}: Docker check right after checkout`);
    const firstDocker = steps(jobs[name] as Job).findIndex(step => /\bdocker run\b|npm run|npm ci|find-ci-receipt/.test((typeof step.run === 'string' ? step.run : '')) && step.name !== 'Check Docker on the runner');
    assert.ok(firstDocker > check, `${name}: Docker check precedes the first Docker use`);
  }
  const check = steps(jobs['v2-shards'] as Job).find(step => step.name === 'Check Docker on the runner');
  assert.match(String(check?.run), /docker info/);
  assert.match(String(check?.run), /exit 1/);
  assert.deepEqual(names(jobs['v2-shards'] as Job).slice(0, 3),
    ['actions/checkout@v4', 'Check Docker on the runner', 'Read protected receipt result']);
  assert.equal(steps(jobs['integration-suite-linux'] as Job).find(step => step.name === check?.name)?.run, check?.run);
  assert.deepEqual(jobs.integration?.needs, ['scope', 'receipts', 'integration-suite-linux']);
  assert.match(String(jobs.integration?.if), /always\(\) && needs\.scope\.result != 'skipped'/);
});

void test('#135 candidate jobs consume only the result of protected receipt lookup', () => {
  const workflow = loadWorkflows().get('ci.yml') ?? assert.fail('ci.yml missing');
  const assertProtectedCheckout = (job: Job) => {
    assert.equal(job['runs-on'], v2Runner);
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
  for (const name of ['v2-shards', 'integration-suite-linux']) {
    const job = workflow.jobs[name] as Job;
    assert.deepEqual(job.needs, ['scope', 'receipts']);
    const consumption = steps(job).find(step => step.id === 'receipt');
    assert.deepEqual(consumption?.env, { REUSED: `\${{ fromJSON(needs.receipts.outputs.reused || '{}')[matrix.name] || 'false' }}` });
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

void test('candidate CI pins Node and npm', () => {
  const jobs = loadWorkflows().get('ci.yml')?.jobs ?? assert.fail('ci.yml missing');
  for (const name of ['scope', 'integration-suite-linux']) {
    const setup = steps(jobs[name] as Job).find(step => step.uses === 'actions/setup-node@v4');
    assert.deepEqual(setup?.with, { 'node-version': '22.22.2' }, name);
  }
  const shardSteps = steps(jobs['integration-suite-linux'] as Job);
  const setup = shardSteps.findIndex(step => step.uses === 'actions/setup-node@v4');
  const install = shardSteps.findIndex(step => step.name === 'Install integration dependencies');
  assert.ok(setup >= 0 && install > setup);
  assert.match(String(shardSteps[install]?.run), /npm install --global npm@10\.9\.7\b/);
  assert.match(String(shardSteps[install]?.run), /test "\$\(npm -v\)" = 10\.9\.7/);

  const v2 = steps(jobs['v2-shards'] as Job).find(step => String(step.name).startsWith('${{ matrix.gate }}'));
  assert.match(String(v2?.run), /docker run .* node:22\.22\.2 /);
  assert.match(String(v2?.run), /test \\\$\(npm -v\) = 10\.9\.7/);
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
    ['ci.yml#v2-shards: candidate job references credentials', copy => { (copy.jobs['v2-shards'] as Job).env = { GH_TOKEN: '${{ github.token }}' }; }],
    ['ci.yml#v2-shards: candidate job references credentials', copy => { (copy.jobs['v2-shards'] as Job).env = { K: '${{ secrets.K }}' }; }],
    ['ci.yml#integration-suite-linux: candidate job references credentials', copy => {
      (copy.jobs['integration-suite-linux'] as Job).environment = 'trusted-admission';
    }],
    ['ci.yml#v2-shards: candidate permissions must be contents: read', copy => {
      (copy.jobs['v2-shards'] as Job).permissions = { contents: 'read', 'id-token': 'write' };
    }],
    ['ci.yml#integration-suite-linux: candidate permissions must be contents: read', copy => {
      (copy.jobs['integration-suite-linux'] as Job).permissions = { contents: 'read', actions: 'read' };
    }],
    ['ci.yml#v2-shards: checkout must disable persist-credentials', copy => {
      delete (checkoutSteps(copy.jobs['v2-shards'] as Job)[0]?.with as Record<string, unknown>)['persist-credentials'];
    }],
  ];
  for (const [expectedViolation, edit] of mutants) {
    const copy = structuredClone(workflow);
    edit(copy);
    assert.ok(violations(new Map([['ci.yml', copy]])).includes(expectedViolation), expectedViolation);
  }
});

void test('#137 only the protected develop push lookup has PR and Checks read permissions', () => {
  const workflow = loadWorkflows().get('ci.yml') ?? assert.fail('ci.yml missing');
  const job = workflow.jobs['admitted-tree'] ?? assert.fail('Missing admitted tree job');
  assert.equal(job.if, "github.event_name == 'push' && github.ref == 'refs/heads/develop'");
  assert.deepEqual(job.permissions, { contents: 'read', 'pull-requests': 'read', checks: 'read' });
  assert.deepEqual(checkoutSteps(job).map(step => step.with),
    [{ ref: '${{ github.sha }}', 'fetch-depth': 130, 'persist-credentials': false }]);
  assert.equal(job.environment, undefined);
  assert.doesNotMatch(JSON.stringify(job), secretReference);
  const lookup = steps(job).find(step => step.id === 'lookup');
  assert.deepEqual(steps(job).filter(step => tokenReference.test(JSON.stringify(step))), [lookup]);
  assert.deepEqual(lookup?.env, { GH_TOKEN: '${{ github.token }}', PREVIOUS_SHA: '${{ github.event.before }}' });
  assert.equal(lookup?.run, 'node tools/find-admitted-tree.ts');
  for (const [name, entry] of Object.entries(workflow.jobs)) {
    if (name !== 'admitted-tree') assert.doesNotMatch(JSON.stringify(entry.permissions ?? {}), /"pull-requests"|"checks"/);
  }
});

void test('#132 the Docker check fails clearly without a CLI or daemon', t => {
  const jobs = loadWorkflows().get('ci.yml')?.jobs ?? assert.fail('ci.yml missing');
  const script = String(steps(jobs['integration-suite-linux'] as Job).find(step => step.name === 'Check Docker on the runner')?.run);
  const directory = mkdtempSync(join(tmpdir(), 'docker-check-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  // Only the fake CLI can run on this PATH.
  writeFileSync(join(directory, 'docker'), '#!/bin/sh\ncase "$1" in\n' +
    '  version|info) test "$DAEMON" = up && echo "$1 ok" ;;\n' +
    'esac\n', { mode: 0o700 });
  const run = (daemon: string, withDocker = true) => {
    const result = spawnSync('/bin/bash', ['-ec', script], {
      encoding: 'utf8',
      env: { PATH: withDocker ? directory : join(directory, 'missing'), DAEMON: daemon },
    });
    assert.ifError(result.error);
    return result;
  };
  const missing = run('up', false);
  assert.notEqual(missing.status, 0);
  assert.match(missing.stdout, /::error::Docker CLI not found/);
  const down = run('down');
  assert.notEqual(down.status, 0);
  assert.match(down.stdout, /::error::Docker daemon unreachable/);
  const up = run('up');
  assert.equal(up.status, 0, up.stdout + up.stderr);
  assert.match(up.stdout, /version ok\ninfo ok/);
});
