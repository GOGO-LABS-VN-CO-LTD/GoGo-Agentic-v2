import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';
import { parse } from 'yaml';
import { guestInstallArgs, guestSlotArgs } from '../../tools/ci-guest-like.ts';
import { critiqueBSlot, pilotSlots, transitionCloseSlot } from './temporal-tap-fixtures.ts';
import { v2UnitShard } from '../../tools/ci-shards.ts';
import { gateCommand, policySchema } from '../../tools/trusted-admission/contract.ts';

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
const timedGroups = ['integration-postgres-a-entry', 'integration-postgres-a', 'integration-postgres-b-publication',
  'integration-postgres-b-publication-reconcile'];

void test('guest-like runs for opted-in drafts and has a standalone dispatch path', () => {
  const definition = workflow('ci-guest-like');
  const job = definition.jobs['guest-like'];
  assert.ok(job);
  const actions = ['opened', 'reopened', 'synchronize', 'converted_to_draft', 'labeled'];
  assert.deepEqual(definition.on.pull_request_target.types, actions);
  assert.deepEqual(definition.on.workflow_call.inputs.candidate_sha, { required: true, type: 'string' });
  const required = { required: true, type: 'string' };
  const { postgres_split_timing: timing, temporal_vm_slot: temporalVmSlot, ...pins } = definition.on.workflow_dispatch.inputs;
  assert.deepEqual(pins, {
    candidate_sha: required, trusted_sha: required, image_pins_sha256: required,
  });
  assert.equal((timing as { default: boolean }).default, false);
  const strategy = job.strategy as { 'fail-fast': boolean; matrix: { group: string } };
  assert.equal(strategy['fail-fast'], false);
  const groups = (event_name: string, postgres_split_timing: boolean, temporal_vm_slot = '') => runInNewContext(
    strategy.matrix.group.trim().slice(3, -2),
    { github: { event_name }, inputs: { postgres_split_timing, temporal_vm_slot }, fromJSON: JSON.parse,
      toJSON: JSON.stringify, format: (template: string, value: string) => template.replace('{0}', () => value) },
    { timeout: 100 },
  ) as unknown;
  const standard = ['containers', ...timedGroups, 'integration-postgres-b-recovery', 'integration-postgres-c',
    'integration-launcher', 'integration-g5-stop', 'integration-temporal-pilot-dispatch-planner', transitionCloseSlot,
    'integration-temporal-pilot-critique-a', 'integration-temporal-pilot-critique-b'];
  assert.deepEqual(groups('workflow_dispatch', true), timedGroups);
  assert.deepEqual(groups('workflow_dispatch', false), standard);
  assert.deepEqual(groups('pull_request_target', true), standard);
  assert.equal(job.env.GUEST_LIKE_GROUP, '${{ matrix.group }}');
  assert.deepEqual(definition.permissions, { contents: 'read' });
  assert.equal(job['runs-on'], "${{ vars.V2_RUNNER == 'blacksmith-4vcpu-ubuntu-2604' && 'blacksmith-4vcpu-ubuntu-2604' || 'ubuntu-24.04' }}");
  const condition = job.if.trim().slice(3, -2)
    .replace('.labels.*.name', '.labels.map(label => label.name)');
  const runs = (github: object, inputs: object = {}) => runInNewContext(condition, {
    github, inputs, contains: (labels: string[], name: string) => labels.includes(name),
  }, { timeout: 100 }) as unknown;
  const dispatch = { event_name: 'workflow_dispatch', ref: 'refs/heads/develop', ref_protected: true };
  assert.equal(runs(dispatch, { candidate_sha: 'candidate', trusted_sha: 'protected' }), true);
  assert.equal(runs({ ...dispatch, ref: 'refs/heads/fixture' },
    { candidate_sha: 'candidate', trusted_sha: 'protected', temporal_vm_slot: critiqueBSlot }), false);
  assert.equal(runs({ ...dispatch, ref_protected: false }, { temporal_vm_slot: critiqueBSlot }), false);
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
  assert.deepEqual(groups('workflow_dispatch', false, critiqueBSlot), [critiqueBSlot]);
  for (const slot of pilotSlots) assert.deepEqual(groups('workflow_dispatch', false, slot), [slot]);
  assert.deepEqual(groups('pull_request_target', false, critiqueBSlot), standard);
  assert.deepEqual(temporalVmSlot, {
    description: 'Run one Temporal pilot slot in KVM.', type: 'string',
  });
  assert.ok(!('temporal_vm_slot' in definition.on.workflow_call.inputs));
});

void test('#518 the workflow requests KVM for exactly one supported protected Temporal slot', t => {
  const step = workflow('ci-guest-like').jobs['guest-like']?.steps.find(step => step.id === 'group');
  assert.ok(step?.run);
  const select = step.run;
  const directory = mkdtempSync(join(tmpdir(), 'guest-like-pilot-workflow-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const tools = join(directory, 'protected/tools');
  const admission = join(tools, 'trusted-admission');
  mkdirSync(admission, { recursive: true });
  const policyPath = join(admission, 'policy.json');
  const policy = readFileSync(new URL('tools/trusted-admission/policy.json', root), 'utf8');
  writeFileSync(policyPath, policy);
  const vm = join(tools, 'ci-guest-like-vm.ts');
  const output = join(directory, 'out');
  const run = (slot: string, timing = 'false') => {
    writeFileSync(output, '');
    const result = spawnSync('bash', ['-ec', select], { cwd: directory, encoding: 'utf8', env: {
      PATH: process.env.PATH, GUEST_LIKE_GROUP: slot, TEMPORAL_VM_SLOT: slot,
      POSTGRES_SPLIT_TIMING: timing, GITHUB_OUTPUT: output,
    } });
    return { status: result.status, stderr: result.stderr, output: readFileSync(output, 'utf8') };
  };
  writeFileSync(vm, `export const supportsTemporalVmSlot = slot => ${JSON.stringify(pilotSlots)}.includes(slot);`);
  for (const slot of pilotSlots) assert.deepEqual(run(slot), { status: 0, stderr: '', output: `run=true\ngroup=${slot}\nkvm=true\n` });
  for (const result of [run('integration-temporal-pilot-unknown'), run(pilotSlots.join(',')), run(critiqueBSlot, 'true')]) {
    assert.equal(result.status, 1);
    assert.equal(result.output, '');
  }
  writeFileSync(policyPath, JSON.stringify({ roster: [] }));
  assert.match(run(critiqueBSlot).stderr, /protected roster/);
  writeFileSync(policyPath, policy);
  writeFileSync(vm, 'export const vmSlots = new Set();');
  assert.match(run(critiqueBSlot).stderr, /protected harness.*does not support/);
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
      "import { result } from './parser.ts'; console.log(result, process.argv.slice(2).join(' '), process.env.GUEST_LIKE_GROUP || 'unsplit');\n");
  }
  const selectGroup = job.steps.find(step => step.id === 'group');
  assert.ok(selectGroup?.run);
  const select = selectGroup.run;
  const execute = (group: string, expectedKvm: string | null = null) => {
    const output = join(directory, 'out');
    writeFileSync(output, '');
    const env = { PATH: process.env.PATH, CANDIDATE_SHA: 'a'.repeat(40), GUEST_LIKE_GROUP: group, GITHUB_OUTPUT: output };
    execFileSync('bash', ['-ec', select], { cwd: directory, env });
    const selected = Object.fromEntries(readFileSync(output, 'utf8').trim().split('\n')
      .filter(Boolean).map(line => line.split('='))) as Record<string, string>;
    assert.equal(selected.kvm ?? null, expectedKvm, group);
    if (selected.run !== 'true') return '';
    return execFileSync('bash', ['-ec', run], {
      cwd: directory, encoding: 'utf8', env: { ...env, GUEST_LIKE_GROUP: selected.group },
    }).trim();
  };
  const expected = `protected protected candidate ${'a'.repeat(40)}`;
  assert.equal(execute('containers', 'true'), expected + ' unsplit');
  assert.equal(execute('integration-launcher'), '');
  writeFileSync(join(directory, 'protected/tools/ci-guest-like-vm.ts'), '');
  const policy = join(directory, 'protected/tools/trusted-admission/policy.json');
  mkdirSync(join(directory, 'protected/tools/trusted-admission'));
  writeFileSync(policy, JSON.stringify({ roster: [{ slot: 'integration-postgres-b' }] }));
  assert.equal(execute('integration-launcher', 'true'), expected + ' integration-launcher');
  assert.equal(execute('integration-postgres-b-publication', 'true'), expected + ' integration-postgres-b');
  assert.equal(execute('integration-postgres-b-recovery'), '');
  assert.equal(execute('integration-temporal-pilot-critique-b'), '');
  writeFileSync(policy, JSON.stringify({ roster: [{ slot: 'integration-postgres-b-publication' }] }));
  assert.equal(execute('containers', 'false'), expected + ' containers');
  assert.equal(execute('integration-postgres-b-publication', 'true'), expected + ' integration-postgres-b-publication');
  assert.equal(execute('integration-postgres-b-recovery', 'true'), expected + ' integration-postgres-b-recovery');
  assert.equal(execute('integration-temporal-pilot-critique-b', 'false'), expected + ' integration-temporal-pilot-critique-b');
  assert.equal(execute(transitionCloseSlot), '');
  const newSlots = ['integration-postgres-a-entry', 'integration-postgres-b-publication-reconcile'];
  for (const slot of newSlots) assert.equal(execute(slot), '');
  writeFileSync(policy, JSON.stringify({ roster: ['integration-postgres-a', 'integration-postgres-b-publication',
    ...newSlots].map(slot => ({ slot })) }));
  for (const slot of newSlots) assert.equal(execute(slot, 'true'), `${expected} ${slot}`);
  writeFileSync(policy, JSON.stringify({ roster: [{ slot: 'integration-postgres-b-publication' }, { slot: transitionCloseSlot }] }));
  assert.equal(execute(transitionCloseSlot, 'false'), expected + ' ' + transitionCloseSlot);
  assert.ok(job.steps.some(step => step.run?.includes('npm --prefix protected ci --ignore-scripts')));
});

void test('G5 KVM preparation uses the protected pin and leaves other slots runnable on failure', () => {
  const job = workflow('ci-guest-like').jobs['guest-like'] ?? assert.fail('missing job');
  const setup = job.steps.at(-2) ?? assert.fail('missing KVM preparation');
  assert.equal(setup.id, 'g5-kvm');
  assert.equal(setup['continue-on-error'], "${{ matrix.group == 'containers' }}");
  for (const command of ['protected/tools/trusted-admission/guest-image.json',
    'qemu-system-x86 qemu-utils xorriso', 'echo "ready=true" >> "$GITHUB_OUTPUT"']) {
    assert.ok(setup.run?.includes(command), command);
  }
  assert.equal(job.steps.at(-1)?.env?.GUEST_LIKE_KVM_READY, '${{ steps.g5-kvm.outputs.ready }}');
  assert.equal(job['timeout-minutes'], 110);
});

void test('KVM preflight uses effective read/write access before marking the VM ready', async t => {
  const setup = workflow('ci-guest-like').jobs['guest-like']?.steps.find(step => step.id === 'g5-kvm')?.run;
  assert.ok(setup);
  // Some offline lanes run without Linux ACL tooling or host privileges.
  const privileged = process.getuid?.() === 0 ? [] : ['sudo', '-n'];
  const hasAclFixture = process.platform === 'linux'
    && (privileged.length === 0 || spawnSync('sudo', ['-n', 'true']).status === 0)
    && spawnSync('setfacl', ['--version']).status === 0;
  t.diagnostic(hasAclFixture ? 'root-owned Linux ACL fixture' : 'unprivileged file mode fixture');
  const asRoot = (command: string, ...args: string[]) => {
    const [executable, ...commandArgs] = [...privileged, command, ...args];
    execFileSync(executable!, commandArgs, { stdio: 'pipe' });
  };
  const groups = execFileSync('id', ['-Gn'], { encoding: 'utf8' }).trim().split(/\s+/);
  const run = setup.replace('test -c /dev/kvm', 'test -f "$KVM_FIXTURE"')
    .replaceAll(/(test -[rw] |node - )\/dev\/kvm/g, '$1"$KVM_FIXTURE"');
  const prepare = 'GITHUB_OUTPUT=$1\nKVM_FIXTURE=$2\nexport PATH="$3"\nsudo() { :; }\ndpkg-query() { :; }';
  const sentinel = 'echo KVM_PREFLIGHT_CONTINUED';
  for (const writeAllowed of [true, false]) {
    await t.test(writeAllowed ? 'read/write without kvm group' : 'read-only access', t => {
      if (!hasAclFixture && (process.getuid?.() === 0 || (writeAllowed && groups.includes('kvm')))) {
        t.skip('fixture requires an unprivileged runner outside the kvm group');
        return;
      }
      const directory = mkdtempSync(join(tmpdir(), 'guest-kvm-'));
      t.after(() => rmSync(directory, { recursive: true, force: true }));
      const imagePin = join(directory, 'protected/tools/trusted-admission');
      mkdirSync(imagePin, { recursive: true });
      writeFileSync(join(imagePin, 'guest-image.json'), '{}');
      const device = join(directory, 'kvm');
      const output = join(directory, 'ready');
      writeFileSync(device, '');
      writeFileSync(output, '');
      const bash = ['bash', '-eo', 'pipefail', '-c', [prepare, run, sentinel].join('\n'),
        'g5-kvm', output, device, process.env.PATH ?? ''];
      let command = bash;
      if (hasAclFixture) {
        const gid = execFileSync('id', ['-g', 'nobody'], { encoding: 'utf8' }).trim();
        chmodSync(directory, 0o755);
        chmodSync(output, 0o644);
        asRoot('chown', 'root:root', device);
        asRoot('chown', `nobody:${gid}`, output);
        const access = writeAllowed ? 'rw' : 'r';
        asRoot('setfacl', '--set', `u::rw,u:nobody:rw,g::---,m::${access},o::---`, device);
        command = [...privileged, 'setpriv', '--reuid=nobody', `--regid=${gid}`, '--clear-groups', ...bash];
      } else {
        chmodSync(device, writeAllowed ? 0o600 : 0o400);
      }
      const [executable = 'bash', ...args] = command;
      const result = spawnSync(executable, args, { cwd: directory, encoding: 'utf8',
        env: { PATH: process.env.PATH } });
      assert.ifError(result.error);
      assert.equal(result.status, writeAllowed ? 0 : 1, result.stderr);
      assert.equal(readFileSync(output, 'utf8'), writeAllowed ? 'ready=true\n' : '');
      assert.equal(result.stdout.includes('KVM_PREFLIGHT_CONTINUED'), writeAllowed);
      if (!writeAllowed) assert.match(result.stderr, /\/dev\/kvm.*O_RDWR.*EACCES/);
    });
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
  git('checkout', '--detach', merge);
  const timing = (candidate: string, trusted: string) => execFileSync('bash', ['-eo', 'pipefail', '-c', select], {
    cwd: directory, env: { PATH: process.env.PATH, EVENT: 'workflow_dispatch', CANDIDATE_SHA: candidate,
      TRUSTED_SHA: trusted, POSTGRES_SPLIT_TIMING: 'true' }, stdio: 'pipe',
  });
  assert.throws(() => timing(topic, merge), { status: 1 });
  assert.throws(() => timing(topic, topic), { status: 1 });
  timing(merge, merge);
  assert.equal(git('rev-parse', 'HEAD'), merge);
});

void test('#480 timing runs only supported protected groups and requires host QEMU evidence', t => {
  const job = workflow('ci-guest-like').jobs['guest-like'] ?? assert.fail('missing job');
  const select = job.steps.find(step => step.id === 'group')?.run ?? assert.fail('missing group selection');
  const run = job.steps.at(-1)?.run ?? assert.fail('missing guest invocation');
  const directory = mkdtempSync(join(tmpdir(), 'postgres-split-timing-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const tools = join(directory, 'protected/tools');
  mkdirSync(join(tools, 'trusted-admission'), { recursive: true });
  const policy = join(tools, 'trusted-admission/policy.json');
  const output = join(directory, 'out');
  const env = { ...process.env, POSTGRES_SPLIT_TIMING: 'true', GITHUB_OUTPUT: output };
  const shell = (command: string, group: string) => spawnSync('bash', ['-ec', command], {
    cwd: directory, env: { ...env, GUEST_LIKE_GROUP: group }, encoding: 'utf8',
  });
  writeFileSync(policy, JSON.stringify({ roster: timedGroups.map(slot => ({ slot })) }));
  assert.equal(shell(select, timedGroups[0]!).status, 1);
  symlinkSync(fileURLToPath(new URL('tools/postgres-split-timing.ts', root)), join(tools, 'postgres-split-timing.ts'));
  for (const slot of timedGroups) {
    writeFileSync(output, '');
    const selected = shell(select, slot);
    assert.equal(selected.status, 0, selected.stderr);
    assert.equal(readFileSync(output, 'utf8'), `run=true\ngroup=${slot}\nkvm=true\n`);
  }
  writeFileSync(policy, JSON.stringify({ roster: [{ slot: 'integration-postgres-a' }] }));
  assert.equal(shell(select, timedGroups[0]!).status, 1);

  const slot = 'integration-postgres-a-entry';
  const baseline = readFileSync(new URL('tools/postgres-a-baseline/a-entry.tap', root), 'utf8').trimEnd()
    .split('\n').map(line => `[${slot}] ${line}`).join('\n');
  const timing = (ms: number) => `Admission QEMU: outcome=success qemuElapsedMs=${ms} exitStatus=0 signal=null`;
  for (const [tap, host, harnessExit, expected] of [
    [baseline, timing(648000), 0, 0],
    [baseline, timing(648001), 0, 1],
    [baseline, `[${slot}] ${timing(1)}`, 0, 1],
    [baseline, `${timing(1)}\n${timing(2)}`, 0, 1],
    [baseline.replace(/^.*#391.*\n/mu, ''), timing(1), 0, 1],
    [baseline, timing(1), 1, 1],
  ] as const) {
    writeFileSync(join(tools, 'ci-guest-like.ts'),
      `console.log(${JSON.stringify(tap)}); console.error(${JSON.stringify(host)}); process.exitCode = ${harnessExit};\n`);
    const result = shell(run, slot);
    assert.equal(result.status, expected, result.stdout + result.stderr);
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
  const slots = roster.map(gate => guestSlotArgs(config, gateCommand(gate, roster)));
  assert.equal(slots.length, 19);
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
    assert.deepEqual(args.slice(-5), ['npm', '--ignore-scripts', 'run', '--silent', gateCommand(gate, roster)]);
    if (gate.kind === 'check' || v2UnitShard(gate.slot)) {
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
