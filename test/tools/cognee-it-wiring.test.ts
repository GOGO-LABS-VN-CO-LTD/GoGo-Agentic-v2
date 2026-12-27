import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { runInNewContext } from 'node:vm';
import { parse } from 'yaml';
import { slotGateProblem } from '../../tools/integration-one-gate.ts';
import { guestDockerHost, guestHome, guestRuntime, runCogneeIt, type CogneeEnv, type CogneeHost } from '../../tools/run-cognee-it.ts';
import { policySchema } from '../../tools/trusted-admission/contract.ts';
import { sha256 } from '../../tools/trusted-admission/guest-image/lock.ts';

// #576 B1: integration-cognee wiring (ruling night/brainb1-cognee-wiring.md). Hosted CI prepares images and the model
// cache in a connected step; tools/run-cognee-it.ts only chooses paths and runs `run-oracle.sh run` once.
const repository = realpathSync(new URL('../../', import.meta.url).pathname);
const slot = 'integration-cognee';
const policyText = readFileSync(join(repository, 'tools/trusted-admission/policy.json'), 'utf8');
const gate = policySchema.parse(JSON.parse(policyText)).roster.find(entry => entry.slot === slot);
const prepName = 'Prepare F-05 images and model cache';

type Step = { name?: string; id?: string; if?: string; run?: string };
type Job = { steps: Step[] };
const jobOf = (file: string, job: string) =>
  (parse(readFileSync(join(repository, '.github/workflows', file), 'utf8')) as { jobs: Record<string, Job> }).jobs[job]
    ?? assert.fail(`missing job ${file}:${job}`);
const lanes = [
  { file: 'integration-one.yml', job: 'run', slotStep: 'Run ' },
  { file: 'ci.yml', job: 'integration-suite-linux', slotStep: 'Temporal integration' },
] as const;

void test('#576 package script and roster name the one wrapper for every integration-cognee lane', () => {
  const scripts = (JSON.parse(readFileSync(join(repository, 'package.json'), 'utf8')) as { scripts: Record<string, string> }).scripts;
  assert.equal(scripts['test:cognee:it'], 'TESTCONTAINERS_RYUK_DISABLED=true node --import tsx tools/run-cognee-it.ts');
  assert.ok(gate?.kind === 'tap');
  assert.equal(gate.script, 'test:cognee:it');
  assert.equal(gate.minimum, 35);
});

void test('#576 hosted prep runs after the Docker check, before any npm run, only for a fresh integration-cognee run', () => {
  for (const { file, job, slotStep } of lanes) {
    const steps = jobOf(file, job).steps;
    const index = (match: (step: Step) => boolean) => steps.findIndex(match);
    const prep = index(step => step.name === prepName);
    assert.ok(prep >= 0, file);
    assert.equal(steps.filter(step => step.name === prepName).length, 1, file);
    assert.ok(prep > index(step => step.name === 'Check Docker on the runner'), file);
    assert.ok(prep < index(step => step.name?.startsWith(slotStep) ?? false), file);
    const firstNpmRun = index(step => /\bnpm run\b/u.test(step.run ?? ''));
    assert.ok(prep < firstNpmRun, file);
    if (file === 'ci.yml') assert.ok(prep > index(step => step.id === 'receipt'), 'the reuse decision exists before prep');
    const condition = steps[prep]?.if ?? assert.fail(`${file}: prep has no condition`);
    const evaluate = (name: string, reused: string) => runInNewContext(condition, {
      inputs: { slot: name }, matrix: { name }, steps: { receipt: { outputs: { reused } } },
    }, { timeout: 100 }) as unknown;
    assert.equal(evaluate(slot, 'false'), true, file);
    assert.equal(evaluate('integration-temporal-br20', 'false'), false, file);
    assert.equal(evaluate('integration-postgres-a', 'false'), false, file);
    // integration-one has no receipt; full CI skips a reused protected receipt.
    assert.equal(evaluate(slot, 'true'), file === 'integration-one.yml', file);
  }
});

function runPrep(t: TestContext, file: string, oracleScript: string) {
  const run = jobOf(file, lanes.find(lane => lane.file === file)!.job).steps.find(step => step.name === prepName)?.run
    ?? assert.fail('missing prep');
  const work = mkdtempSync(join(tmpdir(), 'f05-prep-'));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  const oracle = join(work, 'deploy/cognee/f05/run-oracle.sh');
  mkdirSync(dirname(oracle), { recursive: true });
  writeFileSync(oracle, oracleScript);
  const runnerTemp = join(work, 'runner-temp');
  mkdirSync(runnerTemp);
  const calls = join(work, 'calls');
  const githubEnv = join(work, 'github-env');
  writeFileSync(calls, '');
  writeFileSync(githubEnv, '');
  // GitHub's default shell for `run`: bash --noprofile --norc -eo pipefail.
  const result = spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', '-c', run], {
    cwd: work, encoding: 'utf8',
    env: { PATH: process.env.PATH, RUNNER_TEMP: runnerTemp, GITHUB_ENV: githubEnv, F05_CALLS: calls },
  });
  assert.ifError(result.error);
  return { result, runnerTemp, calls: readFileSync(calls, 'utf8').split('\n').filter(Boolean), env: readFileSync(githubEnv, 'utf8') };
}

// The connected commands, recorded; fetch-models refuses an existing destination exactly as fetch_models.py does.
const recordingOracle = (failPull = false) => `printf '%s\\n' "$*" >> "$F05_CALLS"
case "$1" in
  pull) ${failPull ? 'exit 4' : ':'} ;;
  fetch-models) [[ ! -e $2 ]] || { echo 'F05 models: output exists' >&2; exit 7; }; mkdir "$2" ;;
  *) exit 9 ;;
esac
`;

void test('#576 hosted prep pulls, fetches into a fresh RUNNER_TEMP directory and exports the cache path', async t => {
  for (const { file } of lanes) {
    await t.test(file, t => {
      const { result, runnerTemp, calls, env } = runPrep(t, file, recordingOracle());
      assert.equal(result.status, 0, result.stderr);
      assert.equal(calls.length, 2, calls.join('\n'));
      assert.equal(calls[0], 'pull');
      const models = /^fetch-models (.+)$/u.exec(calls[1] ?? '')?.[1] ?? assert.fail(calls.join('\n'));
      assert.match(models, new RegExp(`^${runnerTemp}/f05\\.[A-Za-z0-9]{8}/models$`, 'u'));
      assert.ok(existsSync(models), 'fetch created the destination itself');
      assert.equal(env, `F05_HOSTED_MODELS_DIR=${models}\n`);
    });
    await t.test(`${file}: a failed pull stops before fetch, export and TAP`, t => {
      const { result, calls, env } = runPrep(t, file, recordingOracle(true));
      assert.notEqual(result.status, 0);
      assert.deepEqual(calls, ['pull']);
      assert.equal(env, '');
    });
  }
});

// ---- wrapper ----

const guestEnv: CogneeEnv = {
  PATH: '/usr/local/bin:/usr/bin:/bin', HOME: guestHome, XDG_RUNTIME_DIR: guestRuntime,
  DOCKER_HOST: guestDockerHost, V2_DOCKER_HOST: guestDockerHost, TESTCONTAINERS_RYUK_DISABLED: 'true',
};
type Call = { args: string[]; env: NodeJS.ProcessEnv; cwd: string; existed: boolean[] };

function wrapperFixture(t: TestContext) {
  const work = realpathSync(mkdtempSync(join(tmpdir(), 'cognee-it-')));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  const checkout = join(work, 'checkout');
  for (const path of ['deploy/cognee/f05/models.json', 'tools/trusted-admission/guest-image/inputs.lock.json']) {
    mkdirSync(dirname(join(checkout, path)), { recursive: true });
    copyFileSync(join(repository, path), join(checkout, path));
  }
  const manifestSha = sha256(readFileSync(join(checkout, 'deploy/cognee/f05/models.json')));
  const modelsRoot = join(work, 'opt-models');
  const cache = join(modelsRoot, manifestSha);
  mkdirSync(cache, { recursive: true });
  writeFileSync(join(cache, 'f05-models.sha256'), manifestSha);
  const home = join(work, 'home');
  mkdirSync(home);
  const ipv4 = join(work, 'route');
  const ipv6 = join(work, 'ipv6_route');
  writeFileSync(ipv4, 'Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n');
  writeFileSync(ipv6, '00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000001 00000000 00200001       lo\n');
  const calls: Call[] = [];
  let status = 0;
  const host: CogneeHost = {
    uid: () => 1000,
    ownerUid: () => 0,
    isSocket: path => path === `${guestRuntime}/docker.sock`,
    writable: () => false,
    routeFiles: { ipv4, ipv6 },
    guestModelsRoot: modelsRoot,
    guestScratchParent: home,
    oracle: (args, env, cwd) => {
      calls.push({ args, env, cwd, existed: [args[2] ?? '', env.F05_RUN_ROOT ?? ''].map(path => existsSync(path)) });
      return status;
    },
  };
  const hostedTemp = join(work, 'runner-temp');
  const hostedModels = join(hostedTemp, 'f05.abcdefgh/models');
  mkdirSync(hostedModels, { recursive: true });
  writeFileSync(join(hostedModels, 'f05-models.sha256'), manifestSha);
  const hostedEnv: CogneeEnv = { PATH: '/usr/bin:/bin', GITHUB_ACTIONS: 'true', RUNNER_TEMP: hostedTemp,
    F05_HOSTED_MODELS_DIR: hostedModels, TESTCONTAINERS_RYUK_DISABLED: 'true' };
  const setStatus = (value: number) => { status = value; };
  return { work, checkout, cache, home, ipv4, ipv6, host, calls, setStatus, hostedTemp, hostedModels, hostedEnv };
}

function assertOneRun(call: Call | undefined, checkout: string, modelsDir: string, scratchParent: string) {
  assert.ok(call);
  const [oracle, command, build, models] = call.args;
  assert.equal(call.args.length, 4);
  assert.equal(oracle, join(checkout, 'deploy/cognee/f05/run-oracle.sh'));
  assert.equal(command, 'run');
  assert.equal(models, modelsDir);
  assert.equal(call.cwd, checkout);
  const runRoot = call.env.F05_RUN_ROOT ?? assert.fail('F05_RUN_ROOT missing');
  assert.equal(dirname(build ?? ''), dirname(runRoot));
  assert.equal(build, join(dirname(runRoot), 'build'));
  assert.equal(runRoot, join(dirname(runRoot), 'run'));
  assert.equal(dirname(dirname(runRoot)), scratchParent);
  assert.deepEqual(call.existed, [true, true], 'build and run exist before the oracle starts');
  for (const path of [build ?? '', runRoot]) assert.ok(!path.startsWith(checkout + '/'), path);
  assert.equal(call.env.TESTCONTAINERS_RYUK_DISABLED, 'true');
  assert.ok(!existsSync(dirname(runRoot)), 'scratch is removed after the oracle returns');
}

void test('#576 guest: the wrapper runs the oracle once on the root-owned cache and passes its status through', t => {
  const { checkout, cache, home, host, calls, setStatus } = wrapperFixture(t);
  setStatus(3);
  assert.equal(runCogneeIt(checkout, guestEnv, host), 3);
  assertOneRun(calls[0], checkout, cache, home);
  setStatus(0);
  assert.equal(runCogneeIt(checkout, guestEnv, host), 0);
  assert.equal(calls.length, 2);
  assert.deepEqual(readdirSync(home), []);
});

void test('#576 hosted: the wrapper uses F05_HOSTED_MODELS_DIR and RUNNER_TEMP scratch, never the guest checks', t => {
  const { checkout, host, calls, hostedEnv, hostedModels, hostedTemp, setStatus } = wrapperFixture(t);
  setStatus(1);
  const runner = { ...host, uid: () => 1001, isSocket: () => false, guestModelsRoot: '/nonexistent' };
  assert.equal(runCogneeIt(checkout, hostedEnv, runner), 1);
  assertOneRun(calls[0], checkout, hostedModels, hostedTemp);
});

void test('#576 the wrapper refuses every other environment before any oracle call', async t => {
  type Case = [string, (f: ReturnType<typeof wrapperFixture>) => { env?: CogneeEnv; host?: Partial<CogneeHost> }];
  const cases: Case[] = [
    ['external IPv4 route', f => { writeFileSync(f.ipv4, readFileSync(f.ipv4, 'utf8') + 'eth0\t00000000\t0102000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n'); return {}; }],
    ['external IPv6 route', f => { writeFileSync(f.ipv6, readFileSync(f.ipv6, 'utf8') + '00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003     eth0\n'); return {}; }],
    // A candidate manifest that is not the locked one, even with a cache stamped for it: only the lock check refuses.
    ['wrong manifest', f => {
      const manifest = '{"version":1}\n';
      writeFileSync(join(f.checkout, 'deploy/cognee/f05/models.json'), manifest);
      const cache = join(dirname(f.cache), sha256(manifest));
      mkdirSync(cache);
      writeFileSync(join(cache, 'f05-models.sha256'), sha256(manifest));
      return {};
    }],
    ['missing cache', f => { rmSync(f.cache, { recursive: true }); return {}; }],
    ['corrupt cache stamp', f => { writeFileSync(join(f.cache, 'f05-models.sha256'), '0'.repeat(64)); return {}; }],
    ['writable cache', () => ({ host: { writable: () => true } })],
    ['cache not root-owned', () => ({ host: { ownerUid: () => 1000 } })],
    ['wrong socket', () => ({ env: { ...guestEnv, DOCKER_HOST: 'unix:///var/run/docker.sock' } })],
    ['socket missing', () => ({ host: { isSocket: () => false } })],
    ['not admission', () => ({ host: { uid: () => 0 } })],
    ['Ryuk enabled', () => ({ env: { ...guestEnv, TESTCONTAINERS_RYUK_DISABLED: undefined } })],
    ['mixed guest and hosted', f => ({ env: { ...guestEnv, F05_HOSTED_MODELS_DIR: f.hostedModels } })],
    // Review F-02: a complete, valid hosted environment layered onto the admission guest environment.
    ['full guest plus complete hosted', f => ({ env: { ...guestEnv, ...f.hostedEnv } })],
    ['scratch inside the checkout', f => ({ host: { guestScratchParent: f.checkout } })],
    ['hosted cache outside RUNNER_TEMP', f => ({ env: { ...f.hostedEnv, F05_HOSTED_MODELS_DIR: f.cache } })],
    ['hosted without GITHUB_ACTIONS=true', f => ({ env: { ...f.hostedEnv, GITHUB_ACTIONS: 'false' } })],
    ['hosted cache without stamp', f => { rmSync(join(f.hostedModels, 'f05-models.sha256')); return { env: f.hostedEnv }; }],
    ['hosted missing cache', f => { rmSync(f.hostedModels, { recursive: true }); return { env: f.hostedEnv }; }],
  ];
  for (const [name, prepare] of cases) {
    await t.test(name, t => {
      const f = wrapperFixture(t);
      const { env = guestEnv, host = {} } = prepare(f);
      const errors: string[] = [];
      const original = console.error;
      console.error = (...parts: unknown[]) => { errors.push(parts.join(' ')); };
      try {
        assert.equal(runCogneeIt(f.checkout, env, { ...f.host, ...host }), 1);
      } finally {
        console.error = original;
      }
      assert.deepEqual(f.calls, [], 'no oracle call: nothing is run, pulled or fetched');
      assert.match(errors.join('\n'), /^F05 cognee-it: /mu);
      assert.deepEqual(readdirSync(f.home), [], 'no scratch was created');
    });
  }
});

// ---- TAP gate (TA, guest-like, integration-one) and the hosted temporal step ----

type TapOptions = { nested?: boolean; suffix?: string; twice?: boolean; unrelated?: boolean; repeatOrdinal?: boolean };
function cogneeTap(direct: number, options: TapOptions = {}) {
  assert.ok(gate?.kind === 'tap');
  const cases = Array.from({ length: direct }, (_, i) => [
    `    # Subtest: F-05 case ${i}`,
    ...(options.nested && i === 0 ? ['        # Subtest: nested', '        ok 1 - nested', '        1..1'] : []),
    `    ok ${options.repeatOrdinal && i === direct - 1 ? i : i + 1} - F-05 case ${i}${i === direct - 1 ? options.suffix ?? '' : ''}`,
  ]).flat();
  const total = direct + 1 + (options.nested ? 1 : 0);
  const stream = ['TAP version 13', `# Subtest: ${gate.title}`, ...cases, `    1..${direct}`, `ok 1 - ${gate.title}`, '1..1',
    `# tests ${total}`, '# suites 0', `# pass ${total}`, '# fail 0', '# cancelled 0', '# skipped 0', '# todo 0'].join('\n');
  // A second, differently named, passing TAP stream after the Cognee suite (review F-01).
  const unrelated = ['TAP version 13', '# Subtest: unrelated.test.ts', '    ok 1 - unrelated case', '    1..1',
    'ok 1 - unrelated.test.ts', '1..1', '# tests 2', '# suites 0', '# pass 2', '# fail 0', '# cancelled 0', '# skipped 0',
    '# todo 0'].join('\n');
  if (options.unrelated) return `${stream}\n${unrelated}\n`;
  return options.twice ? `${stream}\n${stream}\n` : `${stream}\n`;
}

void test('#576 integration-cognee TAP: one named suite with 35 direct passes, nothing else', () => {
  assert.equal(slotGateProblem(slot, cogneeTap(35), policyText), undefined);
  assert.ok(slotGateProblem(slot, cogneeTap(34, { nested: true }), policyText), '34 direct plus one nested');
  assert.ok(slotGateProblem(slot, cogneeTap(35, { suffix: ' # SKIP not configured' }), policyText), 'SKIP');
  assert.ok(slotGateProblem(slot, cogneeTap(35, { suffix: ' # TODO later' }), policyText), 'TODO');
  assert.ok(slotGateProblem(slot, cogneeTap(35, { twice: true }), policyText), 'two TAP summaries');
  assert.ok(slotGateProblem(slot, cogneeTap(35, { unrelated: true }), policyText), 'a second, unrelated TAP stream');
  assert.ok(slotGateProblem(slot, cogneeTap(35, { repeatOrdinal: true }), policyText), 'a repeated direct ordinal');
});

void test('#576 the hosted temporal gate applies the same floor to integration-cognee', t => {
  assert.ok(gate?.kind === 'tap');
  const step = jobOf('ci.yml', 'integration-suite-linux').steps.find(entry => entry.id === 'temporal-gate')?.run
    ?? assert.fail('missing temporal gate');
  const [first, ...rest] = step.trim().split('\n');
  assert.equal(first, 'set -o pipefail');
  assert.equal(rest[0], 'npm run "$TEMPORAL_SCRIPT" 2>&1 | tee temporal-integration.log');
  const work = mkdtempSync(join(tmpdir(), 'cognee-hosted-gate-'));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  // The step runs from the checkout root: the gate script, its policy and tsx resolve from there.
  for (const entry of ['tools', 'node_modules', 'package.json']) symlinkSync(join(repository, entry), join(work, entry));
  // Review F-01: Cognee goes through the trusted-admission parser, run from the symlinked checkout layout.
  const gateCommand = 'node --import tsx tools/integration-one-gate.ts "$TEMPORAL_SLOT" temporal-integration.log';
  const runnable = rest.slice(1).join('\n');
  assert.equal(runnable.split(gateCommand).length, 2, 'the Cognee case runs the integration-one gate once');
  const grade = (tap: string) => {
    writeFileSync(join(work, 'temporal-integration.log'), tap);
    return spawnSync('bash', ['-eo', 'pipefail', '-c', runnable], { cwd: work, encoding: 'utf8',
      env: { PATH: process.env.PATH, TEMPORAL_SLOT: slot, TEMPORAL_TITLE: gate.title, TEMPORAL_MINIMUM: String(gate.minimum) } }).status;
  };
  assert.equal(grade(cogneeTap(35)), 0);
  assert.notEqual(grade(cogneeTap(34, { nested: true })), 0);
  assert.notEqual(grade(cogneeTap(35, { suffix: ' # SKIP not configured' })), 0);
  assert.notEqual(grade(cogneeTap(35, { suffix: ' # TODO later' })), 0);
  assert.notEqual(grade(cogneeTap(35, { twice: true })), 0);
  // Review F-01: a valid suite followed by another passing stream, and 35 ok lines with a repeated ordinal.
  assert.deepEqual({ unrelated: grade(cogneeTap(35, { unrelated: true })) !== 0, repeatedOrdinal: grade(cogneeTap(35, { repeatOrdinal: true })) !== 0 },
    { unrelated: true, repeatedOrdinal: true }, 'both are refused');
});
