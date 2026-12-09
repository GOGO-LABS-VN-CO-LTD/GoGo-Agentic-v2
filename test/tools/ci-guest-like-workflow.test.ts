import assert from 'node:assert/strict';
import { execFileSync, spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import { parse } from 'yaml';
import { guestInstallArgs, guestSlotArgs } from '../../tools/ci-guest-like.ts';
import { policySchema } from '../../tools/trusted-admission/contract.ts';

type Job = {
  if: string;
  strategy: unknown;
  'runs-on': string;
  'timeout-minutes': number;
  env: { GUEST_LIKE_GROUP?: string; CANDIDATE_SHA: string; TRUSTED_SHA?: string; TRUSTED_REF?: string };
  steps: { uses?: string; with?: Record<string, unknown>; run?: string; id?: string;
    env?: Record<string, string>; 'continue-on-error'?: boolean | string }[];
  needs?: string | string[];
};
type Workflow = {
  on: { pull_request_target: { types: string[]; branches: string[] };
    workflow_dispatch: { inputs: Record<string, unknown> }; workflow_call: { inputs: Record<string, unknown> } };
  permissions: Record<string, string>;
  jobs: Record<string, Job>;
};

const root = new URL('../../', import.meta.url);
const workflow = (name: string) => parse(readFileSync(new URL(`.github/workflows/${name}.yml`, root), 'utf8')) as Workflow;

void test('guest-like runs for opted-in drafts and has a standalone dispatch path', () => {
  const definition = workflow('ci-guest-like');
  const job = definition.jobs['guest-like'];
  assert.ok(job);
  const actions = ['opened', 'reopened', 'synchronize', 'converted_to_draft', 'labeled'];
  assert.deepEqual(definition.on.pull_request_target.types, actions);
  assert.deepEqual(definition.on.workflow_call.inputs.candidate_sha, { required: true, type: 'string' });
  const required = { required: true, type: 'string' };
  assert.deepEqual(definition.on.workflow_dispatch.inputs, {
    candidate_sha: required, trusted_sha: required, image_pins_sha256: required,
  });
  assert.deepEqual(job.strategy, { 'fail-fast': false, matrix: {
    group: ['containers', 'integration-postgres-a', 'integration-postgres-b', 'integration-postgres-c', 'integration-temporal-lifecycle', 'integration-temporal-pilot', 'integration-launcher', 'integration-g5-stop'],
  } });
  assert.equal(job.env.GUEST_LIKE_GROUP, '${{ matrix.group }}');
  assert.deepEqual(definition.permissions, { contents: 'read' });
  assert.equal(job['runs-on'], 'blacksmith-4vcpu-ubuntu-2604');
  const condition = job.if.trim().slice(3, -2)
    .replace('.labels.*.name', '.labels.map(label => label.name)');
  const runs = (github: object, inputs: object = {}) => runInNewContext(condition, {
    github, inputs, contains: (labels: string[], name: string) => labels.includes(name),
  }, { timeout: 100 }) as unknown;
  const dispatch = { event_name: 'workflow_dispatch', ref: 'refs/heads/develop', ref_protected: true };
  assert.equal(runs(dispatch, { candidate_sha: 'candidate', trusted_sha: 'protected' }), true);
  assert.equal(runs({ ...dispatch, ref: 'refs/heads/fixture' },
    { candidate_sha: 'candidate', trusted_sha: 'protected' }), false);
  for (const action of actions) {
    for (const [draft, labels, expected] of [
      [true, [{ name: 'ci:integration' }], true], [false, [{ name: 'ci:integration' }], false], [true, [], false],
    ] as const) {
      assert.equal(runs({ event_name: 'pull_request_target', ref_protected: true, event: { action, pull_request: { draft, labels } } }), expected);
    }
  }

  assert.deepEqual(definition.on.pull_request_target.branches, ['develop', 'master']);
  assert.equal(job.env.CANDIDATE_SHA, '${{ github.event.pull_request.head.sha || inputs.candidate_sha }}');

  const ci = workflow('ci');
  assert.deepEqual(ci.jobs['guest-like'], {
    if: "github.event_name == 'workflow_dispatch' && inputs.candidate_sha != ''",
    uses: './.github/workflows/ci-guest-like.yml',
    permissions: { contents: 'read' },
    with: {
      candidate_sha: '${{ inputs.candidate_sha }}',
      trusted_sha: '${{ inputs.trusted_sha }}',
      image_pins_sha256: '${{ inputs.image_pins_sha256 }}',
    },
  });
  for (const { needs } of Object.values(ci.jobs)) {
    assert.ok(![needs ?? []].flat().includes('guest-like'));
  }
});

void test('F-01 candidate changes cannot select the executed harness or TAP parser', t => {
  const job = workflow('ci-guest-like').jobs['guest-like'] ?? assert.fail('missing job');
  const run = job.steps.at(-1)?.run ?? assert.fail('missing harness');
  const directory = mkdtempSync(join(tmpdir(), 'guest-like-workflow-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  for (const checkout of ['protected', 'harness', 'candidate']) {
    const tools = join(directory, checkout, 'tools');
    mkdirSync(tools, { recursive: true });
    writeFileSync(join(tools, 'parser.ts'), `export const result = '${checkout}';\n`);
    writeFileSync(join(tools, 'ci-guest-like.ts'),
      "import { result } from './parser.ts'; console.log(result, process.argv.slice(2).join(' '));\n");
  }
  const execute = (group: string) => execFileSync('bash', ['-ec', run], {
    cwd: directory, encoding: 'utf8',
    env: { PATH: process.env.PATH, CANDIDATE_SHA: 'a'.repeat(40), GUEST_LIKE_GROUP: group },
  }).trim();
  const expected = `protected protected candidate ${'a'.repeat(40)}`;
  assert.equal(execute('containers'), expected);
  assert.equal(execute('integration-launcher'), '');
  writeFileSync(join(directory, 'protected/tools/ci-guest-like-vm.ts'), '');
  assert.equal(execute('integration-launcher'), expected);
  assert.ok(job.steps.some(step => step.run?.includes('npm --prefix protected ci --ignore-scripts')));
});

void test('G5 KVM preparation uses the protected pin and leaves other slots runnable on failure', () => {
  const job = workflow('ci-guest-like').jobs['guest-like'] ?? assert.fail('missing job');
  const setup = job.steps.at(-2) ?? assert.fail('missing KVM preparation');
  assert.equal(setup.id, 'g5-kvm');
  assert.equal(setup['continue-on-error'], "${{ matrix.group == 'containers' }}");
  for (const command of ['protected/tools/trusted-admission/guest-image.json', 'test -w /dev/kvm',
    'qemu-system-x86 qemu-utils xorriso', 'echo "ready=true" >> "$GITHUB_OUTPUT"']) {
    assert.ok(setup.run?.includes(command), command);
  }
  assert.equal(job.steps.at(-1)?.env?.GUEST_LIKE_KVM_READY, '${{ steps.g5-kvm.outputs.ready }}');
  assert.equal(job['timeout-minutes'], 110);
});

void test('KVM preflight rejects permission denied before marking the VM ready', t => {
  const setup = workflow('ci-guest-like').jobs['guest-like']?.steps.find(step => step.id === 'g5-kvm')?.run;
  assert.ok(setup);
  const directory = mkdtempSync(join(tmpdir(), 'guest-kvm-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const output = join(directory, 'ready');
  for (const missing of ['group', 'read', 'write', 'none']) {
    writeFileSync(output, '');
    const fixture = `sudo() { :; }
dpkg-query() { :; }
id() { case "$1" in -Gn) echo "$GROUPS_FIXTURE";; *) echo runner;; esac; }
test() { case "$1" in -r) [[ "$MISSING" != read ]];; -w) [[ "$MISSING" != write ]];; *) return 0;; esac; }`;
    const boot = `echo 'QEMU launched'
if [[ "$MISSING" != none ]]; then
  echo 'Could not access KVM kernel module: Permission denied' >&2
  exit 1
fi`;
    const result: SpawnSyncReturns<string> = spawnSync('bash', ['-ec', [fixture, setup, boot].join('\n')], { encoding: 'utf8',
      env: { PATH: process.env.PATH, GITHUB_OUTPUT: output, MISSING: missing,
        GROUPS_FIXTURE: missing === 'group' ? 'runner nokvm' : 'runner kvm' } });
    assert.equal(result.status, missing === 'none' ? 0 : 1, missing);
    assert.equal(readFileSync(output, 'utf8'), missing === 'none' ? 'ready=true\n' : '');
    assert.equal(result.stdout.includes('QEMU launched'), missing === 'none', result.stderr);
    if (missing !== 'none') assert.match(result.stderr, /Permission denied.*\/dev\/kvm.*kvm group/);
  }
});

void test('KVM is granted only to the host runner and masked from the TAP daemon', () => {
  const setup = workflow('ci-guest-like').jobs['guest-like']?.steps.find(step => step.id === 'g5-kvm')?.run
    ?? assert.fail('missing KVM preparation');
  assert.doesNotMatch(setup, /0666|kvm4all/);
  assert.match(setup, /sudo chown root:root \/dev\/kvm/);
  assert.ok(setup.includes('sudo setfacl --set "u::rw,u:$(id -un):rw,g::---,m::rw,o::---" /dev/kvm'));

  const harness = readFileSync(new URL('tools/ci-guest-like.ts', root), 'utf8');
  const daemonStart = /docker\('daemon start', \[([\s\S]+?)\]\);/.exec(harness)?.[1]
    ?? assert.fail('missing daemon start');
  assert.ok(daemonStart.includes("'--user=1000:1000'"));
  assert.ok(daemonStart.includes("...bind('/dev/null', '/dev/kvm', true)"));
  assert.doesNotMatch(daemonStart, /--device|bind\('\/dev\/kvm'/);
});

void test('F-01 dispatch selects only first-parent develop history', t => {
  const job = workflow('ci-guest-like').jobs['guest-like'] ?? assert.fail('missing job');
  const select = job.steps.find(step => step.run?.includes('checkout --detach'))?.run ?? assert.fail('missing selection');
  const directory = mkdtempSync(join(tmpdir(), 'guest-like-history-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const repo = join(directory, 'protected');
  execFileSync('git', ['init', '-q', '-b', 'develop', repo]);
  const git = (...args: string[]) => execFileSync('git', ['-C', repo, '-c', 'user.name=fixture',
    '-c', 'user.email=fixture@example.invalid', ...args], { encoding: 'utf8' }).trim();
  const tree = git('write-tree');
  const base = git('commit-tree', tree, '-m', 'develop base');
  const topic = git('commit-tree', tree, '-p', base, '-m', 'topic');
  const merge = git('commit-tree', tree, '-p', base, '-p', topic, '-m', 'develop merge');
  git('update-ref', 'refs/heads/develop', merge);
  const replay = (sha: string) => execFileSync('bash', ['-eo', 'pipefail', '-c', select], {
    cwd: directory, env: { PATH: process.env.PATH, EVENT: 'workflow_dispatch', TRUSTED_SHA: sha }, stdio: 'pipe',
  });
  assert.throws(() => replay(topic), { status: 1 });
  assert.equal(git('rev-parse', 'HEAD'), merge);
  for (const sha of [merge, base]) {
    replay(sha);
    assert.equal(git('rev-parse', 'HEAD'), sha);
  }
});

void test('F-03 replay selects the same trusted object when develop advances', () => {
  const job = workflow('ci-guest-like').jobs['guest-like'] ?? assert.fail('missing job');
  const selected = job.env.TRUSTED_SHA ?? job.env.TRUSTED_REF ?? assert.fail('missing trusted SHA');
  const expression = selected.trim().slice(3, -2);
  const inputs = { candidate_sha: 'a'.repeat(40), trusted_sha: 'b'.repeat(40) };
  for (const sha of ['c'.repeat(40), 'd'.repeat(40)]) {
    const github = { event_name: 'workflow_dispatch', event: { pull_request: {} }, ref: 'refs/heads/develop', sha };
    assert.equal(runInNewContext(expression, { github, inputs }, { timeout: 100 }), inputs.trusted_sha);
  }
  assert.deepEqual(workflow('ci-guest-like').on.workflow_call.inputs.trusted_sha, { required: true, type: 'string' });
  const validate = job.steps[0]?.run ?? assert.fail('missing input validation');
  const runtime = `node@sha256:${'c'.repeat(64)}`;
  const daemon = `docker@sha256:${'d'.repeat(64)}`;
  const hash = createHash('sha256').update(`${runtime}\n${daemon}\n`).digest('hex');
  const replay = (daemonImage: string, trustedSha = inputs.trusted_sha, event = 'workflow_dispatch') => execFileSync('bash', ['-ec', validate], {
    encoding: 'utf8', env: { PATH: process.env.PATH, EVENT: event, CANDIDATE_SHA: inputs.candidate_sha,
      TRUSTED_SHA: trustedSha, EXPECTED_IMAGE_PINS: hash,
      GUEST_LIKE_RUNTIME_IMAGE: runtime, GUEST_LIKE_DAEMON_IMAGE: daemonImage },
  });
  assert.match(replay(daemon), new RegExp(hash));
  assert.throws(() => replay(`docker@sha256:${'e'.repeat(64)}`), { status: 1 });

  const github = { event_name: 'pull_request_target', sha: 'c'.repeat(40),
    event: { pull_request: { base: { sha: 'd'.repeat(40) } } } };
  assert.equal(runInNewContext(expression, { github, inputs }, { timeout: 100 }), github.sha);
  assert.match(replay(daemon, github.sha, github.event_name), new RegExp(hash));
  assert.throws(() => replay(daemon, 'develop', github.event_name), { status: 1 });
});

void test('container commands enforce offline install and read-only guest slots', () => {
  const config = {
    image: `node@sha256:${'a'.repeat(64)}`, source: '/stage/source', modules: '/stage/modules',
    dist: '/stage/dist', cache: '/stage/cache', home: '/stage/home',
  };
  const mounts = (args: string[]) => args.flatMap((arg, index) => arg === '--mount' ? [args[index + 1]] : []);
  const tmpfs = (args: string[]) => args.flatMap((arg, index) => arg === '--tmpfs' ? [args[index + 1]] : []);
  const nonExecutableTmp = '/tmp:rw,nosuid,nodev,mode=1777';
  const daemon = {
    name: 'guest-like-daemon', runtime: '/stage/docker-runtime', cli: '/stage/docker-cli',
    buildx: '/stage/docker-buildx', scratch: '/stage/scratch',
  };
  const install = guestInstallArgs(config);
  const policy = policySchema.parse(JSON.parse(
    readFileSync(new URL('tools/trusted-admission/policy.json', root), 'utf8'),
  ));
  const roster = policy.roster.filter(gate => gate.slot !== 'integration-g5-stop');
  const slots = roster.map(gate => guestSlotArgs(config, gate.script));
  assert.equal(slots.length, 11);
  for (const args of [install, ...slots]) {
    for (const flag of ['--network=none', '--pull=never', '--read-only', '--platform=linux/amd64',
      '--cap-drop=ALL', '--security-opt=no-new-privileges']) {
      assert.ok(args.includes(flag), flag);
    }
    assert.equal(args[args.indexOf('--user') + 1], '1000:1000');
    assert.equal(args[args.indexOf('--entrypoint') + 1], '/usr/bin/env');
    assert.equal(args[args.indexOf(config.image) + 1], '-i');
    assert.ok(args.includes('HOME=/home/admission'));
    assert.ok(args.includes('GIT_CONFIG_VALUE_0=/checkout'));
    assert.ok(args.includes('NPM_CONFIG_IGNORE_SCRIPTS=true'));
  }
  const common = [
    'type=bind,src=/stage/source,dst=/checkout,readonly',
    'type=bind,src=/stage/home,dst=/home/admission,readonly',
  ];
  assert.deepEqual(mounts(install), [
    ...common, 'type=bind,src=/stage/modules,dst=/checkout/node_modules',
    'type=bind,src=/stage/dist,dst=/checkout/dist', 'type=bind,src=/stage/cache,dst=/cache,readonly',
  ]);
  assert.deepEqual(install.slice(-6), ['npm', 'ci', '--offline', '--ignore-scripts', '--no-audit', '--no-fund']);
  assert.deepEqual(tmpfs(install), [nonExecutableTmp]);
  assert.ok(install.includes('NPM_CONFIG_GLOBALCONFIG=/dev/null'));
  assert.ok(!install.some(arg => arg.startsWith('NPM_CONFIG_USERCONFIG=')));
  assert.ok(!install.some(arg => arg.includes('/v2-tmp')));
  for (const [index, gate] of roster.entries()) {
    const args = slots[index] ?? assert.fail(gate.slot);
    assert.deepEqual(mounts(args), [
      ...common, 'type=bind,src=/stage/modules,dst=/checkout/node_modules,readonly',
      'type=bind,src=/stage/dist,dst=/checkout/dist',
    ]);
    assert.deepEqual(args.slice(-5), ['npm', '--ignore-scripts', 'run', '--silent', gate.script]);
    if (gate.slot === 'v2') {
      assert.deepEqual(tmpfs(args), ['/tmp:rw,exec,nosuid,nodev,uid=1000,gid=1000,mode=0700']);
      assert.ok(args.indexOf('TMPDIR=/tmp') > args.indexOf('-i'));
      assert.deepEqual(args.slice(-9, -7), ['sh', '-ec']);
    } else {
      assert.deepEqual(tmpfs(args), [nonExecutableTmp]);
      assert.ok(!args.some(arg => arg.includes('/v2-tmp')));
      const tapArgs = guestSlotArgs(config, gate.script, daemon);
      assert.deepEqual(tmpfs(tapArgs), [nonExecutableTmp], gate.slot);
      assert.equal(tapArgs.includes('V2_TELEGRAM_PROCESS_TRACE=1'), gate.script === 'test:it:a', gate.slot);
      assert.equal(tapArgs[tapArgs.indexOf('--user') + 1], '1000:1000', gate.slot);
      assert.ok(!tapArgs.some(arg => /--privileged|--device|\/dev\/kvm/.test(arg)), gate.slot);
    }
  }
});
