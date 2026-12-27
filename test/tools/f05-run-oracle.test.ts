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
if [[ $1 != context && -n \${F05_EXPECT_HOST:-} ]]; then
  [[ \${DOCKER_HOST:-} == "$F05_EXPECT_HOST" && -z \${DOCKER_CONTEXT:-} ]] || exit 8
fi
case "$1 $2" in
  'image inspect')
    ref=\${!#}
    if [[ $4 == *RepoDigests* ]]; then grep -Fxq "$ref" "$F05_STUB_LOCAL" || exit 1; digest "$ref"; exit 0; fi
    echo linux/amd64 ;;
  'image tag') ;;
  'context inspect') [[ -z \${F05_STUB_CONTEXT_FAIL:-} ]] || { echo 'context not found' >&2; exit 1; }
    echo "\${F05_STUB_ENDPOINT:-unix:///var/run/docker.sock}" ;;
  'context show') echo "\${F05_STUB_CONTEXT:-default}" ;;
  'buildx inspect') printf 'Name:          %s\\nDriver:        %s\\n' "$3" "\${F05_STUB_DRIVER:-docker}" ;;
  'buildx build')
    while (( $# )); do if [[ $1 == --iidfile ]]; then printf 'sha256:%064d\\n' 1 > "$2"; fi; shift; done
    printf '%s\\n' 'F05 entrypoints: pristine ok' 'F05 entrypoints: patched ok' 'F05 entrypoints: imports ok' \\
      'F05 routes: ok' 'F05 recorder: correlation ok' 'F05 gate: E evidence and bearer binding ok' \\
      'F05 runtime user: gate imports ok' 'F05 runtime user: collector readable ok' ;;
  'compose '*)
    if [[ " $* " == *' down '* && \${F05_STUB_DOWN_FAIL:-} == 1 ]]; then echo 'Error: network in use' >&2; exit 1; fi
    if [[ -n \${F05_STUB_SERVICE_LOGS:-} ]]; then
      if [[ " $* " == *' ps --all --quiet '* ]]; then echo "cid-\${!#}"
      elif [[ " $* " == *' ps --all '* ]]; then printf '%s\\n' 'cognee-gate state=exited status=Exited (137) ports=' 'front state=running status=Up ports=127.0.0.1:40000->8443/tcp'
      elif [[ " $* " == *' logs '* ]]; then cat "$F05_STUB_SERVICE_LOGS"; fi
    fi ;;
  *)
    case "$1" in
      pull) ref=\${!#}; printf '%s\\n' "$ref" >> "$F05_STUB_LOCAL" ;;
      info) echo 'ncpu=2 mem_total=6000000000 rootless=name=rootless' ;;
      inspect) printf '%s status=exited exit=137 oom_killed=true\\n' "\${!#}" ;;
      stats) printf '%s cpu=0.00%% mem=5.9GiB / 6GiB mem_pct=98.50%% pids=40\\n' "\${!#}" ;;
      *) exit 9 ;;
    esac ;;
esac
`;
// Enough of openssl for run-oracle.sh pki: every -keyout/-out file and the CA serial exist afterwards.
const opensslStub = `#!/usr/bin/env bash
if [[ $1 == rand ]]; then echo 0123456789abcdef; exit 0; fi
prev=
for arg in "$@"; do
  case "$prev" in -keyout|-out) : > "$arg" ;; -CA) : > "\${arg%.crt}.srl" ;; esac
  prev=$arg
done
if [[ " $* " == *' -outform DER '* ]]; then printf 'der'; fi
`;
// The lane's test suite: records its call and exits with F05_STUB_NODE_STATUS.
const nodeStub = `#!/usr/bin/env bash
printf 'node %s\\n' "$*" >> "$F05_STUB_LOG"
exit "\${F05_STUB_NODE_STATUS:-0}"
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
  for (const [name, body] of [['docker', dockerStub], ['python3', pythonStub], ['openssl', opensslStub], ['node', nodeStub]] as const) {
    writeFileSync(join(bin, name), body);
    chmodSync(join(bin, name), 0o755);
  }
  const log = join(work, 'calls.log');
  const localFile = join(work, 'local.txt');
  writeFileSync(log, '');
  writeFileSync(localFile, local.map(ref => `${ref}\n`).join(''));
  const scratch = join(work, 'scratch');
  mkdirSync(scratch);
  const oracleWith = (env: Record<string, string>, ...args: string[]) => {
    const result = spawnSync('bash', [join(f05, 'run-oracle.sh'), ...args], {
      cwd: work, encoding: 'utf8', timeout: 30_000,
      env: { PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`, HOME: work, TMPDIR: scratch,
        F05_STUB_LOG: log, F05_STUB_LOCAL: localFile, ...env },
    });
    assert.ifError(result.error);
    return { status: result.status, output: result.stdout + result.stderr, calls: readFileSync(log, 'utf8').split('\n').filter(Boolean) };
  };
  const oracle = (...args: string[]) => oracleWith({}, ...args);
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
  return { work, repo, scratch, oracle, oracleWith, runDir };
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

void test('#580 build checks both bases locally, then runs every target on the local builder with no cache, pull or network', t => {
  const { scratch, oracle } = fixture(t);
  const result = oracle('build', join(scratch, 'build'));
  assert.equal(result.status, 0, result.output);
  const builds = result.calls.filter(call => call.startsWith('docker buildx build '));
  assert.equal(builds.length, 2);
  for (const [index, target] of ['gate', 'collector'].entries()) {
    assert.match(builds[index] ?? '',
      new RegExp(`^docker buildx build --builder default --load --pull=false --network=none --no-cache --target ${target} `));
  }
  // Both base digests and the builder driver are checked before the first build starts.
  const first = result.calls.findIndex(call => call.startsWith('docker buildx build '));
  for (const ref of bases) {
    const at = result.calls.findIndex(call => call.startsWith('docker image inspect') && call.endsWith(ref));
    assert.ok(at >= 0 && at < first, ref);
  }
  const inspect = result.calls.indexOf('docker buildx inspect default');
  assert.ok(inspect >= 0 && inspect < first, result.calls.join('\n'));
  assert.equal(result.calls.filter(call => /^docker (?:pull|build)\b/.test(call)).length, 0, result.calls.join('\n'));
  assert.match(readFileSync(join(scratch, 'build/images.env'), 'utf8'), /^gate_image=sha256:0{63}1$/m);
});

for (const missing of bases) {
  void test(`#580 build starts no build when base ${missing.split(':')[0]} is not local with its digest`, t => {
    const { scratch, oracle } = fixture(t, [...thirdParty, ...bases.filter(ref => ref !== missing)]);
    const result = oracle('build', join(scratch, 'build'));
    assert.equal(result.status, 1, result.output);
    assert.ok(result.output.includes(`F05 build: base ${missing} is not local with its pinned digest`), result.output);
    assert.equal(result.calls.filter(call => /^docker (?:pull|build|buildx)\b/.test(call)).length, 0, result.calls.join('\n'));
  });
}

void test('#580 build refuses a builder that is not the engine\'s local docker driver', t => {
  const { scratch, oracleWith } = fixture(t);
  const remote = oracleWith({ F05_STUB_CONTEXT: 'ci', F05_STUB_DRIVER: 'docker-container' }, 'build', join(scratch, 'build'));
  assert.equal(remote.status, 1, remote.output);
  assert.match(remote.output, /F05 build: builder default does not use the local docker driver \(docker-container\)/);
  assert.equal(remote.calls.filter(call => call.startsWith('docker buildx build ')).length, 0, remote.calls.join('\n'));
  // A validated named context uses the default builder on the pinned endpoint.
  const named = oracleWith({ F05_STUB_CONTEXT: 'rootless' }, 'build', join(scratch, 'build-2'));
  assert.equal(named.status, 0, named.output);
  assert.ok(named.calls.filter(call => call.startsWith('docker buildx build ')).every(call => call.startsWith('docker buildx build --builder default --load ')));
});

void test('#580 remote endpoints are refused before digest inspection even with the docker driver', t => {
  for (const env of <Record<string, string>[]>[
    { F05_STUB_ENDPOINT: 'ssh://remote', F05_STUB_CONTEXT: 'ci' },
    { DOCKER_HOST: 'tcp://remote:2375' },
    { DOCKER_HOST: 'unix:///var/run/docker.sock', DOCKER_CONTEXT: 'ci', F05_STUB_ENDPOINT: 'tcp://remote:2375' },
    { DOCKER_HOST: 'unix:///tmp/other.sock' },
  ]) {
    const { scratch, oracleWith } = fixture(t);
    const result = oracleWith({ ...env }, 'build', join(scratch, 'build'));
    assert.equal(result.status, 1, result.output);
    assert.match(result.output, /unexpected Docker endpoint/);
    assert.ok(result.calls.every(call => call.startsWith('docker context ')), result.calls.join('\n'));
  }
});

void test('#580 local context and clean guest environment pin all Docker operations to the lane socket', t => {
  const hosted = 'unix:///var/run/docker.sock';
  const guest = 'unix:///run/user/1000/docker.sock';
  for (const env of <Record<string, string>[]>[
    { DOCKER_CONTEXT: 'ci', F05_EXPECT_HOST: hosted },
    { DOCKER_HOST: guest, XDG_RUNTIME_DIR: '/run/user/1000', F05_EXPECT_HOST: guest },
  ]) {
    const { scratch, oracleWith } = fixture(t);
    for (const dir of ['build', 'models']) mkdirSync(join(scratch, dir));
    const result = oracleWith({ ...env }, 'run', join(scratch, 'build'), join(scratch, 'models'));
    assert.equal(result.status, 0, result.output);
  }
});

void test('#580 down fails when compose down --volumes fails', t => {
  const { oracleWith, runDir } = fixture(t);
  const run = runDir();
  writeFileSync(join(run, 'ports.env'), '');
  const failed = oracleWith({ F05_STUB_DOWN_FAIL: '1' }, 'down', run);
  assert.equal(failed.status, 1, failed.output);
  assert.match(failed.output, /F05 down: compose down --volumes failed for /);
  assert.match(failed.output, /Error: network in use/);
  const ok = oracleWith({}, 'down', run);
  assert.equal(ok.status, 0, ok.output);
  assert.ok(ok.calls.some(call => call.startsWith(`docker compose --project-name ${project} `) && call.endsWith(' down --volumes --timeout 20')));
});

for (const [name, env, status, message] of [
  ['passing suite, teardown fails', { F05_STUB_DOWN_FAIL: '1' }, 1, /F05 run: compose down failed/],
  ['failing suite, teardown ok', { F05_STUB_NODE_STATUS: '3' }, 3, undefined],
  ['failing suite, teardown fails', { F05_STUB_NODE_STATUS: '3', F05_STUB_DOWN_FAIL: '1' }, 3, /F05 run: compose down failed/],
  ['passing suite, teardown ok', {}, 0, undefined],
] as const) {
  void test(`#580 run lane status: ${name}`, t => {
    const { scratch, oracleWith } = fixture(t);
    for (const dir of ['build', 'root', 'models']) mkdirSync(join(scratch, dir));
    const result = oracleWith({ ...env, F05_RUN_ROOT: join(scratch, 'root') }, 'run', join(scratch, 'build'), join(scratch, 'models'));
    assert.equal(result.status, status, result.output);
    // The suite ran, and the stack was torn down after it on every path.
    const suite = result.calls.findIndex(call => call.startsWith('node --import tsx --test '));
    const down = result.calls.findIndex(call => call.startsWith('docker compose ') && call.includes(' down --volumes '));
    assert.ok(suite >= 0 && down > suite, result.calls.join('\n'));
    if (message) assert.match(result.output, message);
    else assert.doesNotMatch(result.output, /compose down failed/);
  });
}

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

void test('#576 diagnose prints service state and log tails, redacted, prefixed and bounded, on the pinned project', t => {
  const { work, oracleWith, runDir } = fixture(t);
  const run = runDir();
  writeFileSync(join(run, 'ports.env'), '');
  const logs = join(work, 'services.txt');
  const secretLines = ['gate | password admin-secret in a DSN', 'gate | jwt-secret leaked', 'gate | dsn gate-secret',
    'gate | Authorization: Bearer abc.def-ghi', 'gate | token eyJhbGciOi.eyJzdWIi.c2lnbmF0dXJl',
    'gate | \u001b[31mcolour\u001b[0m ' + 'y'.repeat(1000)];
  writeFileSync(logs, [...secretLines, ...Array.from({ length: 500 }, (_, i) => `gate | line ${i}`)].join('\n') + '\n');
  const result = oracleWith({ F05_STUB_SERVICE_LOGS: logs }, 'diagnose', run);
  assert.equal(result.status, 0, result.output);
  const lines = result.output.split('\n').filter(Boolean);
  assert.ok(lines.every(line => line.startsWith('F05 diag: ')), result.output);
  assert.ok(lines.length <= 160, String(lines.length));
  assert.ok(lines.every(line => line.length <= 'F05 diag: '.length + 300));
  for (const secret of ['admin-secret', 'jwt-secret', 'gate-secret', 'abc.def-ghi', 'eyJhbGciOi', '\u001b']) {
    assert.ok(!result.output.includes(secret), secret);
  }
  assert.match(result.output, /<redacted>/);
  assert.match(result.output, /Bearer <redacted>/);
  assert.match(result.output, /<jwt-redacted>/);
  assert.match(result.output, /^F05 diag: ncpu=2 mem_total=6000000000 /m);
  assert.match(result.output, /^F05 diag: cognee-gate state=exited status=Exited \(137\) ports=$/m);
  assert.match(result.output, /^F05 diag: cid-cognee-gate status=exited exit=137 oom_killed=true$/m);
  assert.match(result.output, /^F05 diag: cid-cognee-gate cpu=0\.00% mem=5\.9GiB \/ 6GiB mem_pct=98\.50% pids=40$/m);
  assert.ok(result.calls.includes('docker stats --no-stream --format cognee-gate cpu={{.CPUPerc}} mem={{.MemUsage}} mem_pct={{.MemPerc}} pids={{.PIDs}} cid-cognee-gate'),
    result.calls.join('\n'));
  const compose = result.calls.filter(call => call.startsWith('docker compose '));
  assert.ok(compose.length > 0 && compose.every(call => call.startsWith(`docker compose --project-name ${project} `)), compose.join('\n'));
  assert.ok(compose.some(call => call.endsWith(' logs --no-color --timestamps --tail 100 cognee-gate')));
  assert.ok(compose.some(call => call.endsWith(' logs --no-color --timestamps --tail 20 front')));
  assert.ok(!result.calls.some(call => / (pull|up|down|rm|kill|stop|restart)( |$)/.test(call.replace(/^docker compose --project-name \S+ /, ''))),
    result.calls.join('\n'));
});

void test('#576 diagnose is best effort: a failing engine still exits 0 with what it saw', t => {
  const { oracleWith, runDir } = fixture(t);
  const run = runDir();
  writeFileSync(join(run, 'ports.env'), '');
  const result = oracleWith({}, 'diagnose', run);
  assert.equal(result.status, 0, result.output);
  assert.match(result.output, /^F05 diag: --- compose ps --all ---$/m);
  assert.match(result.output, /^F05 diag: cognee-gate: no container$/m);
});

// #576: BuildKit 0.21+ (moby/buildkit#5943) gives a directory that COPY --chmod writes into the copied files' mode. The
// admission guest's Docker 29 does; GitHub-hosted Docker 28.0.4 does not. Model that per stage: every directory a COPY
// --chmod lands in takes its mode, a RUN `chmod <mode> <dir>...` sets it, and the stage's runtime USER must be able to
// traverse every such directory. Each stage also proves it as that user, and the build requires both proofs.
function copyChmodDirectories(dockerfile: string) {
  const stages: { name: string; user: string; modes: Map<string, number>; userChecked: boolean }[] = [];
  const logical = dockerfile.replace(/\\\n/g, ' ').split('\n');
  for (const line of logical) {
    const from = /^FROM \S+ AS (\S+)$/.exec(line);
    if (from) { stages.push({ name: from[1]!, user: 'root', modes: new Map(), userChecked: false }); continue; }
    const stage = stages.at(-1);
    if (!stage) continue;
    const copy = /^COPY (.*)$/.exec(line);
    if (copy) {
      const words = copy[1]!.trim().split(/\s+/);
      const chmod = words.find(word => word.startsWith('--chmod='));
      const dest = words.at(-1)!;
      if (chmod) stage.modes.set(dest.endsWith('/') ? dest.slice(0, -1) : dest.slice(0, dest.lastIndexOf('/')), Number.parseInt(chmod.slice(8), 8));
      continue;
    }
    const user = /^USER (\S+)$/.exec(line);
    if (user) { stage.user = user[1]!; continue; }
    if (/^RUN /.test(line)) {
      for (const match of line.matchAll(/chmod (0[0-7]{3}) ((?:\/\S+ ?)+)/g)) {
        for (const dir of match[2]!.trim().split(' ')) if (stage.modes.has(dir.replace(/;$/, ''))) stage.modes.set(dir.replace(/;$/, ''), Number.parseInt(match[1]!, 8));
      }
      if (stage.user !== 'root' && /F05 runtime user: /.test(line)) stage.userChecked = true;
    }
  }
  return stages;
}

void test('#576 every directory a COPY --chmod writes into stays traversable by the stage\'s runtime user, and the build proves it', () => {
  const dockerfile = readFileSync(join(root, 'deploy/cognee/f05/Dockerfile'), 'utf8');
  const stages = copyChmodDirectories(dockerfile);
  assert.deepEqual(stages.map(stage => stage.name), ['gate', 'collector']);
  for (const stage of stages) {
    assert.notEqual(stage.user, 'root', stage.name);
    assert.ok(stage.modes.size > 0, stage.name);
    for (const [dir, mode] of stage.modes) {
      assert.equal(mode & 0o005, 0o005, `${stage.name}: ${dir} ends ${mode.toString(8)} for ${stage.user} under BuildKit 0.21+`);
    }
    assert.ok(stage.userChecked, `${stage.name}: no RUN as ${stage.user} proves runtime access`);
  }
  const oracle = readFileSync(join(root, 'deploy/cognee/f05/run-oracle.sh'), 'utf8');
  for (const marker of ['F05 runtime user: gate imports ok', 'F05 runtime user: collector readable ok']) {
    assert.ok(dockerfile.includes(`print('${marker}')`), marker);
    assert.ok(oracle.includes(`grep -Fq '${marker}' "$log"`), marker);
  }
});

// #576 delta review F-04..F-06: redaction covers every spelling of the bearer separator, withholds free-form output when
// a redaction value cannot be read, and diagnose never exits nonzero.
function diagnoseWithLogs(t: TestContext, lines: string[], prepare: (run: string) => void = () => undefined, env: Record<string, string> = {}) {
  const { work, oracleWith, runDir } = fixture(t);
  const run = runDir();
  writeFileSync(join(run, 'ports.env'), '');
  const logs = join(work, 'services.txt');
  writeFileSync(logs, lines.join('\n') + '\n');
  prepare(run);
  return { run, ...oracleWith({ F05_STUB_SERVICE_LOGS: logs, ...env }, 'diagnose', run) };
}

void test('#576 F-04 bearer credentials are redacted for any scheme case and any whitespace separator', t => {
  const tokens = ['tok-upper-two-spaces', 'tok-tab', 'tok-lower', 'tok-mixed-many'];
  const result = diagnoseWithLogs(t, [`gate | Authorization: BEARER  ${tokens[0]}`, `gate | Authorization: Bearer\t${tokens[1]}`,
    `gate | authorization: bearer ${tokens[2]}`, `gate | x: bEaReR \t  ${tokens[3]} trailing`]);
  assert.equal(result.status, 0, result.output);
  for (const token of tokens) assert.ok(!result.output.includes(token), token);
  // The stub serves the same log for both tails (gate 100, front 20): four lines, twice.
  assert.equal(result.output.match(/Bearer <redacted>/g)?.length, 8, result.output);
  assert.doesNotMatch(result.output, /BEARER|bEaReR|bearer/);
  assert.match(result.output, /Bearer <redacted> trailing/);
});

function replacePasswordFileWithDirectory(run: string) {
  const passwordPath = join(run, 'secrets/pg-admin-password');
  rmSync(passwordPath);
  mkdirSync(passwordPath);
}

for (const [name, prepare] of [
  ['an unreadable secret file', replacePasswordFileWithDirectory],
  ['a removed secret file', (run: string) => rmSync(join(run, 'secrets/gate-dsn'))],
  ['a stack.env without the JWT secret', (run: string) => writeFileSync(join(run, 'stack.env'), `F05_RUN_ID=${runId}\n`)],
] as const) {
  void test(`#576 F-05 ${name} withholds every free-form line instead of publishing unredacted logs`, t => {
    const result = diagnoseWithLogs(t, ['gate | startup failed: password admin-secret', 'gate | dsn gate-secret', 'gate | jwt jwt-secret'], prepare);
    assert.equal(result.status, 0, result.output);
    for (const secret of ['admin-secret', 'gate-secret', 'jwt-secret', 'startup failed']) assert.ok(!result.output.includes(secret), secret);
    assert.match(result.output, /^F05 diag: <output suppressed: a redaction value is unavailable>$/m);
  });
}

void test('#576 F-05 dump_logs on teardown withholds logs the same way', t => {
  const { work, oracleWith, runDir } = fixture(t);
  const run = runDir();
  writeFileSync(join(run, 'ports.env'), '');
  const logs = join(work, 'services.txt');
  writeFileSync(logs, 'gate | password admin-secret\n');
  replacePasswordFileWithDirectory(run);
  const result = oracleWith({ F05_STUB_SERVICE_LOGS: logs }, 'down', run);
  assert.equal(result.status, 0, result.output);
  assert.ok(!result.output.includes('admin-secret'));
  assert.match(result.output, /^F05 log: <output suppressed: a redaction value is unavailable>$/m);
});

void test('#576 F-06 diagnose exits 0 with one status line for a removed run directory', t => {
  const removed = diagnoseWithLogs(t, [], run => rmSync(run, { recursive: true, force: true }));
  assert.equal(removed.status, 0, removed.output);
  assert.match(removed.output, /^F05 diag: run directory unavailable$/m);
  assert.ok(!removed.calls.some(call => call.startsWith('docker compose ')), removed.calls.join('\n'));
});

void test('#576 F-06 diagnose exits 0 with one status line for a failed context lookup, and still refuses a remote endpoint', t => {
  const lookup = diagnoseWithLogs(t, [], undefined, { DOCKER_CONTEXT: 'other', F05_STUB_CONTEXT_FAIL: '1' });
  assert.equal(lookup.status, 0, lookup.output);
  assert.match(lookup.output, /^F05 diag: Docker endpoint unavailable or refused; no engine query made$/m);
  assert.deepEqual(lookup.calls.filter(call => !call.startsWith('docker context ')), [], lookup.calls.join('\n'));
  // The endpoint check still holds: a remote endpoint is refused, not queried.
  const remote = diagnoseWithLogs(t, [], undefined, { DOCKER_HOST: 'tcp://203.0.113.9:2376' });
  assert.equal(remote.status, 0, remote.output);
  assert.match(remote.output, /^F05 diag: Docker endpoint unavailable or refused/m);
  assert.deepEqual(remote.calls, [], remote.calls.join('\n'));
});
