import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join, resolve } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';

// #580: run-oracle.sh in the offline guest never fetches or pulls, builds every verifier stage afresh, gives each run
// its own Compose project and keeps scratch outside the checkout. Docker and python3 are recording stubs here.
const root = resolve(import.meta.dirname, '../..');
const runId = '20261226T010203Z-42';
const project = `gogo-f05-${runId.toLowerCase()}`;
const thirdParty = [
  'pgvector/pgvector:0.8.1-pg17@sha256:3e8b3adfd27b5707128f60956f62a793c3c9326ea8cfaf0eab7adccb5d700b21',
  'nginx:1.29.3-alpine@sha256:b3c656d55d7ad751196f21b7fd2e8d4da9cb430e32f646adcf92441b72f82b14',
];
const bases = [
  'cognee/cognee:1.6.10@sha256:b000b272e7216d55e8e961b1badf8961d9f978d5d84b20e69a7757bac21d6906',
  'python:3.12-slim-bookworm@sha256:782412e85d0f0984994c290652577d4018aff08145c85b262bb63dc0c7522254',
];

const dockerStub = `#!/usr/bin/env bash
printf 'docker %s\\n' "$*" >> "$F05_STUB_LOG"
digest() { printf '%s@%s\\n' "\${1%%:*}" "\${1##*@}"; }
case "$1 $2" in
  'image inspect')
    ref=\${!#}
    if [[ $4 == *RepoDigests* ]]; then grep -Fxq "$ref" "$F05_STUB_LOCAL" || exit 1; digest "$ref"; exit 0; fi
    echo linux/amd64 ;;
  'image tag') ;;
  'compose '*) ;;
  *)
    case "$1" in
      pull) ref=\${!#}; printf '%s\\n' "$ref" >> "$F05_STUB_LOCAL" ;;
      build)
        while (( $# )); do if [[ $1 == --iidfile ]]; then printf 'sha256:%064d\\n' 1 > "$2"; fi; shift; done
        printf '%s\\n' 'F05 entrypoints: pristine ok' 'F05 entrypoints: patched ok' 'F05 entrypoints: imports ok' \\
          'F05 routes: ok' 'F05 recorder: correlation ok' ;;
      *) exit 9 ;;
    esac ;;
esac
`;
const pythonStub = `#!/usr/bin/env bash
printf 'python3 %s\\n' "$*" >> "$F05_STUB_LOG"
case "$*" in
  *fetch_models.py\\ verify*) echo 'F05 models: verify ok (12 files, manifest stub)' ;;
  *fetch_models.py\\ fetch*) mkdir -p "\${!#}" ;;
  *socket*) echo 40000 ;;
  *) exit 9 ;;
esac
`;

function fixture(t: TestContext, local: string[] = [...thirdParty, ...bases]) {
  const work = mkdtempSync(join(tmpdir(), 'f05-oracle-'));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  const repo = join(work, 'repo');
  const f05 = join(repo, 'deploy/cognee/f05');
  cpSync(join(root, 'deploy/cognee/f05'), f05, { recursive: true });
  const bin = join(work, 'bin');
  mkdirSync(bin);
  for (const [name, body] of [['docker', dockerStub], ['python3', pythonStub]] as const) {
    writeFileSync(join(bin, name), body);
    chmodSync(join(bin, name), 0o755);
  }
  const log = join(work, 'calls.log');
  const localFile = join(work, 'local.txt');
  writeFileSync(log, '');
  writeFileSync(localFile, local.map(ref => `${ref}\n`).join(''));
  const scratch = join(work, 'scratch');
  mkdirSync(scratch);
  const oracle = (...args: string[]) => {
    const result = spawnSync('bash', [join(f05, 'run-oracle.sh'), ...args], {
      cwd: work, encoding: 'utf8', timeout: 30_000,
      env: { PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`, HOME: work, TMPDIR: scratch,
        F05_STUB_LOG: log, F05_STUB_LOCAL: localFile },
    });
    assert.ifError(result.error);
    return { status: result.status, output: result.stdout + result.stderr, calls: readFileSync(log, 'utf8').split('\n').filter(Boolean) };
  };
  // What `run-oracle.sh pki` leaves behind, without generating keys.
  const runDir = (name = 'run') => {
    const dir = join(scratch, name);
    mkdirSync(join(dir, 'secrets'), { recursive: true });
    writeFileSync(join(dir, 'secrets/pg-admin-password'), 'admin-secret\n');
    writeFileSync(join(dir, 'secrets/gate-dsn'), 'postgres://login:gate-secret@postgres:5432/test\n');
    writeFileSync(join(dir, 'stack.env'), `F05_RUN_ID=${runId}\nBRAIN_JWT_SECRET=jwt-secret\n`);
    writeFileSync(join(scratch, 'images.env'), 'gate_image=sha256:aa\ncollector_image=sha256:bb\n');
    mkdirSync(join(scratch, 'models'), { recursive: true });
    return dir;
  };
  return { work, repo, scratch, oracle, runDir };
}

void test('#580 models only verifies: a missing cache fails and nothing is fetched or created', t => {
  const { scratch, oracle } = fixture(t);
  const absent = join(scratch, 'absent');
  const missing = oracle('models', absent);
  assert.equal(missing.status, 1, missing.output);
  assert.match(missing.output, /fetching is the explicit connected step fetch-models/);
  assert.equal(existsSync(absent), false);
  assert.deepEqual(missing.calls, []);
  mkdirSync(join(scratch, 'present'));
  const present = oracle('models', join(scratch, 'present'));
  assert.equal(present.status, 0, present.output);
  assert.equal(present.calls.length, 1);
  assert.match(present.calls[0] ?? '', /fetch_models\.py verify .*models\.json .*present$/);
  const fetched = oracle('fetch-models', join(scratch, 'fetched'));
  assert.equal(fetched.status, 0, fetched.output);
  assert.match(fetched.calls.at(-1) ?? '', /fetch_models\.py fetch .*models\.json .*fetched$/);
});

for (const command of ['create', 'up'] as const) {
  void test(`#580 ${command} pulls nothing and uses one Compose project per run`, t => {
    const { scratch, oracle, runDir } = fixture(t);
    const run = runDir();
    const result = oracle(command, run, join(scratch, 'images.env'), join(scratch, 'models'));
    assert.equal(result.status, 0, result.output);
    assert.equal(result.calls.filter(call => /^docker pull\b/.test(call)).length, 0, result.calls.join('\n'));
    const compose = result.calls.filter(call => call.startsWith('docker compose '));
    assert.equal(compose.length, 2, compose.join('\n'));
    for (const call of compose) assert.ok(call.startsWith(`docker compose --project-name ${project} --project-directory `), call);
    assert.match(compose[0] ?? '', / config --quiet$/);
    assert.match(compose[1] ?? '', command === 'create'
      ? / create --no-build --pull never postgres collector cognee-gate front$/
      : / up --detach --no-build --pull never postgres collector cognee-gate front$/);
    for (const ref of thirdParty) assert.ok(result.calls.some(call => call.startsWith('docker image inspect') && call.endsWith(ref)), ref);
  });

  void test(`#580 ${command} fails on a third-party image that is not local, without pulling it`, t => {
    const { scratch, oracle, runDir } = fixture(t, [thirdParty[0]!, ...bases]);
    const result = oracle(command, runDir(), join(scratch, 'images.env'), join(scratch, 'models'));
    assert.equal(result.status, 1, result.output);
    assert.match(result.output, /nginx:1\.29\.3-alpine@sha256:[0-9a-f]{64} is not local with its pinned digest/);
    assert.equal(result.calls.filter(call => /^docker (?:pull|compose)\b/.test(call)).length, 0, result.calls.join('\n'));
  });
}

void test('#580 create refuses a missing model cache and a run id that cannot name a project', t => {
  const { scratch, oracle, runDir } = fixture(t);
  const noModels = oracle('create', runDir('a'), join(scratch, 'images.env'), join(scratch, 'none'));
  assert.equal(noModels.status, 1, noModels.output);
  assert.match(noModels.output, /model cache .* does not exist/);
  const bad = runDir('b');
  writeFileSync(join(bad, 'stack.env'), 'F05_RUN_ID=../escape\n');
  const badId = oracle('create', bad, join(scratch, 'images.env'), join(scratch, 'models'));
  assert.equal(badId.status, 1, badId.output);
  assert.match(badId.output, /stack\.env has no valid F05_RUN_ID/);
  assert.equal(badId.calls.filter(call => call.startsWith('docker compose ')).length, 0);
});

void test('#580 build runs every target with no cache, no pull and no network', t => {
  const { scratch, oracle } = fixture(t);
  const result = oracle('build', join(scratch, 'build'));
  assert.equal(result.status, 0, result.output);
  const builds = result.calls.filter(call => call.startsWith('docker build '));
  assert.equal(builds.length, 2);
  for (const [index, target] of ['gate', 'collector'].entries()) {
    assert.match(builds[index] ?? '', new RegExp(`^docker build --pull=false --network=none --no-cache --target ${target} `));
  }
  assert.match(readFileSync(join(scratch, 'build/images.env'), 'utf8'), /^gate_image=sha256:0{63}1$/m);
});

void test('#580 pull is the only command that pulls: four pinned images for linux/amd64', t => {
  const { oracle } = fixture(t, []);
  const result = oracle('pull');
  assert.equal(result.status, 0, result.output);
  assert.deepEqual(result.calls.filter(call => call.startsWith('docker pull ')),
    [...bases, ...thirdParty].map(ref => `docker pull --quiet --platform linux/amd64 ${ref}`));
});

void test('#580 run keeps the build directory and run root outside the checkout', t => {
  const { repo, scratch } = fixture(t);
  mkdirSync(join(scratch, 'models'));
  for (const [build, runRoot] of [[join(repo, '.f05-build'), scratch], [scratch, join(repo, '.f05-run')]] as const) {
    mkdirSync(build, { recursive: true });
    mkdirSync(runRoot, { recursive: true });
    const result = spawnSync('bash', [join(repo, 'deploy/cognee/f05/run-oracle.sh'), 'run', build, join(scratch, 'models')], {
      cwd: scratch, encoding: 'utf8', timeout: 30_000, env: { PATH: process.env.PATH, F05_RUN_ROOT: runRoot },
    });
    assert.equal(result.status, 1, result.stdout + result.stderr);
    assert.match(result.stderr, /is inside the checkout/);
  }
});

void test('#580 the F-05 Dockerfile names no remote frontend', () => {
  const dockerfile = readFileSync(join(root, 'deploy/cognee/f05/Dockerfile'), 'utf8');
  assert.doesNotMatch(dockerfile, /^\s*#\s*syntax\s*=/im);
});
