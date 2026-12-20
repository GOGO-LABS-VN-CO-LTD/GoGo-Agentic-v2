import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { integrationShards, v2UnitShards } from '../../tools/ci-shards.ts';
import { unitTap } from './unit-tap-fixtures.ts';
import { executorRequest, gateCommand, hash, policyPath, policySchema, rosterDigest, selectRoster } from '../../tools/trusted-admission/contract.ts';
import { requireUnchangedPolicy } from '../../tools/trusted-admission/control.ts';
import { fixtures } from '../../tools/trusted-admission/e2e-fixtures.ts';
import { inspect, parseTree, verifiedChanges } from '../../tools/trusted-admission/inspect.ts';
import { observeSuite } from '../../tools/trusted-admission/gate.ts';
import { requireObservation } from '../../tools/trusted-admission/verify.ts';
import { critiqueANames, critiqueASlot, legacyDispatchPlannerOnlyNames, historicalDispatchPlannerGate,
  historicalDispatchPlannerNames, historicalTransitionCloseGate, pilotTap, pilotSlots, transitionCloseNames } from './temporal-tap-fixtures.ts';

const root = resolve(import.meta.dirname, '../..');
const policyBytes = readFileSync(join(root, policyPath));
const protectedPolicy = policySchema.parse(JSON.parse(policyBytes.toString()));
const baseline = process.env.TA_FIXTURE_BASELINE === '1';
const fixtureGitEnv = {
  ...process.env, GIT_AUTHOR_DATE: '2026-11-21T00:00:00Z', GIT_COMMITTER_DATE: '2026-11-21T00:00:00Z',
};

function newRepo(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'admission-git-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const git = (...args: string[]) => execFileSync('git', args, {
    cwd: dir, env: fixtureGitEnv, stdio: ['ignore', 'pipe', 'pipe'],
  });
  const text = (...args: string[]) => git(...args).toString().trimEnd();
  git('init', '--quiet');
  git('config', 'user.name', 'Admission fixture');
  git('config', 'user.email', 'fixture@example.invalid');
  function write(path: string, bytes: string | Buffer) {
    const fullPath = join(dir, path);
    mkdirSync(dirname(fullPath), { recursive: true });
    writeFileSync(fullPath, bytes);
  }
  function snapshot(message: string, ...parents: string[]) {
    git('add', '--all');
    return text('commit-tree', text('write-tree'), '-m', message, ...parents.flatMap(parent => ['-p', parent]));
  }
  function reset(commit: string) {
    git('read-tree', '--reset', '-u', commit);
  }
  write(policyPath, policyBytes);
  return { dir, git, text, write, snapshot, reset };
}

void test('S4 fixtures bind exact paths, rename scope and policy-change state in both CI lanes', t => {
  const { dir, write, snapshot, reset } = newRepo(t);
  for (const fixture of Object.values(fixtures)) {
    if (fixture.change === 'policy-edit') continue;
    const paths = fixture.change === 'rename' ? fixture.paths.slice(1) : fixture.paths;
    for (const path of paths) write(path, path.endsWith('.md') ? '# Fixture\n' : 'export {};\n');
  }
  const base = snapshot('Common base');
  for (const [name, fixture] of Object.entries(fixtures)) {
    reset(base);
    if (fixture.change === 'rename') {
      const [destination, source] = fixture.paths;
      assert.ok(destination && source);
      mkdirSync(dirname(join(dir, destination)), { recursive: true });
      renameSync(join(dir, source), join(dir, destination));
    } else if (fixture.change === 'policy-edit') {
      write(policyPath, Buffer.concat([policyBytes, Buffer.from('\n')]));
    } else {
      for (const path of fixture.paths) {
        write(path, path.endsWith('.md') ? '# Updated fixture\n' : 'export {};\n// S4 fixture\n');
      }
    }
    const head = snapshot(name, base);
    const { evaluation, policy, changedPaths } = inspect(dir, 'develop', base, head, base);
    assert.deepEqual(changedPaths, fixture.paths);
    assert.equal(evaluation.scope, fixture.scope);
    assert.equal(evaluation.policyChanged, fixture.policyChanged);
    assert.deepEqual(selectRoster(policy, evaluation.scope), selectRoster(protectedPolicy, fixture.scope));
    const legacy = spawnSync(process.execPath, [join(root, 'tools/ci-scope.ts'), base, head], {
      cwd: dir, env: { ...process.env, GITHUB_OUTPUT: '' }, encoding: 'utf8',
    });
    assert.equal(legacy.status, 0, legacy.stderr);
    assert.equal(legacy.stdout, `v2=${fixture.scope !== 'none'}\nintegration=${fixture.scope === 'full'}\n`);
    t.diagnostic(`${name}: fixture=${hash(JSON.stringify(fixture))} base=${base} head=${head} scope=${evaluation.scope}`);
  }
});

void test('C3 protected diff finds runtime and policy paths after the first 300', t => {
  const { dir, write, snapshot } = newRepo(t);
  const docs = Array.from({ length: 300 }, (_, index) => `docs/adr/${String(index).padStart(4, '0')}.md`);
  for (const path of docs) write(path, 'Old text\n');
  const base = snapshot('Protected base');
  for (const path of docs) write(path, 'New text\n');
  write('src/z-runtime.ts', 'export {};\n');
  write('tools/z-verifier.ts', 'export {};\n');
  const candidate = snapshot('Candidate', base);
  const { evaluation, changedPaths: fullPaths, policyPaths } = inspect(dir, 'develop', base, candidate, base);
  assert.deepEqual(fullPaths.slice(0, 300), docs);
  assert.equal(evaluation.scope, 'full');
  assert.deepEqual(policyPaths, ['tools/z-verifier.ts']);
  assert.equal(evaluation.policyChanged, true);
});

void test('TA1-F-03 rejects a whole-record omission accepted by the legacy CI scope CLI', t => {
  const { dir, git, write, snapshot } = newRepo(t);
  write('docs/adr/note.md', 'Old text\n');
  const base = snapshot('Base');
  write('docs/adr/note.md', 'New text\n');
  write('tools/z-verifier.ts', 'export {};\n');
  const candidate = snapshot('Candidate', base);
  const raw = git('diff', '--raw', '--no-abbrev', '-z', '--no-renames', '--no-ext-diff', '--ignore-submodules=none',
    `${base}...${candidate}`, '--');
  const firstRecord = raw.subarray(0, raw.indexOf(0, raw.indexOf(0) + 1) + 1);
  const baseTree = parseTree(git('ls-tree', '-r', '-z', base));
  const headTree = parseTree(git('ls-tree', '-r', '-z', candidate));
  assert.deepEqual(verifiedChanges(raw, baseTree, headTree).map(({ path }) => path),
    ['docs/adr/note.md', 'tools/z-verifier.ts']);

  // Override only the raw diff response. The legacy CLI still parses it and reads the real blobs.
  const rawFile = join(dir, 'partial-diff');
  write('partial-diff', firstRecord);
  const bin = join(dir, 'bin');
  mkdirSync(bin);
  writeFileSync(join(bin, 'git'), '#!/bin/sh\nif [ "$1" = diff ]; then exec cat "$TA_DIFF_FILE"; fi\nPATH="$TA_GIT_PATH" exec git "$@"\n',
    { mode: 0o755 });
  const path = process.env.PATH ?? '/usr/bin:/bin';
  const legacyScope = (gitPath: string) => spawnSync(process.execPath, [
    '--import', import.meta.resolve('tsx'), join(root, 'tools/ci-scope.ts'), base, candidate,
  ], { cwd: dir, env: { ...process.env, PATH: gitPath, TA_DIFF_FILE: rawFile, TA_GIT_PATH: path, GITHUB_OUTPUT: '' }, encoding: 'utf8' });
  const complete = legacyScope(path);
  assert.equal(complete.status, 0, complete.stderr);
  assert.equal(complete.stdout, 'v2=true\nintegration=true\n');
  const partial = legacyScope(`${bin}${delimiter}${path}`);
  assert.ifError(partial.error);
  t.diagnostic(`rawDiff=${hash(firstRecord)} bytes=${firstRecord.length}/${raw.length} legacyStatus=${partial.status} legacyScope=${JSON.stringify(partial.stdout)}`);
  if (baseline) {
    assert.notEqual(partial.status, 0, 'The legacy CI scope CLI should reject an incomplete raw diff');
    return;
  }
  assert.equal(partial.status, 0, partial.stderr);
  assert.equal(partial.stdout, 'v2=false\nintegration=false\n');
  assert.throws(() => verifiedChanges(firstRecord, baseTree, headTree), /incomplete/);
  t.diagnostic('verifiedChanges rejected the same raw diff as incomplete');
  assert.throws(() => verifiedChanges(raw.subarray(0, -1), baseTree, headTree), /Truncated/);
});

void test('C3 retains both rename paths and compares stacked candidates against the protected target', t => {
  const { dir, git, write, snapshot } = newRepo(t);
  write('docs/adr/old.md', 'Old ADR\n');
  const base = snapshot('Protected target');
  write('src/old.md', 'Runtime source\n');
  const stacked = snapshot('Stacked base', base);
  write('docs/adr/old.md', 'New ADR\n');
  const docsOnly = snapshot('Docs on top of stacked base', stacked);
  assert.equal(inspect(dir, 'develop', stacked, docsOnly, base).evaluation.scope, 'none');
  const protectedComparison = inspect(dir, 'develop', base, docsOnly, base);
  assert.equal(protectedComparison.evaluation.scope, 'full');
  assert.equal(protectedComparison.evaluation.mergeBaseSha, base);
  assert.equal(protectedComparison.evaluation.policyChanged, false);

  git('mv', 'src/old.md', 'docs/adr/new.md');
  const renamed = snapshot('Candidate rename', docsOnly);
  const comparison = inspect(dir, 'develop', stacked, renamed, base);
  assert.equal(comparison.evaluation.scope, 'full');
  assert.deepEqual(comparison.changedPaths, ['docs/adr/new.md', 'docs/adr/old.md', 'src/old.md']);
});

void test('C3 classifies Markdown from both blobs and rejects a missing changed object', t => {
  const { dir, text, write, snapshot } = newRepo(t);
  write('docs/adr/note with\nnewline.md', 'Plain text\n');
  write('docs/adr/link.md', 'Plain text\n');
  const base = snapshot('Protected target');
  write('docs/adr/note with\nnewline.md', Buffer.from([0xc0, 0xaf]));
  const nonText = snapshot('Invalid UTF-8 blob', base);
  assert.equal(inspect(dir, 'develop', base, nonText, base).evaluation.scope, 'v2');

  rmSync(join(dir, 'docs/adr/link.md'));
  symlinkSync('note with\nnewline.md', join(dir, 'docs/adr/link.md'));
  const link = snapshot('Symlink candidate', nonText);
  assert.equal(inspect(dir, 'develop', nonText, link, base).evaluation.scope, 'v2');
  const blob = text('rev-parse', `${nonText}:docs/adr/note with\nnewline.md`);
  rmSync(join(dir, '.git', 'objects', blob.slice(0, 2), blob.slice(2)));
  assert.throws(() => inspect(dir, 'develop', base, link, base), /Missing or invalid diff\/policy blob/);
});

void test('C3 scans policy past 3,000 paths and requires a full run for empty or oversized deltas', t => {
  const { dir, write, snapshot } = newRepo(t);
  const base = snapshot('Protected target');
  assert.equal(inspect(dir, 'develop', base, base, base).evaluation.scope, 'full');
  for (let index = 0; index < 3001; index++) write(`docs/adr/${index}.md`, 'Plain text\n');
  write('tools/z-verifier.ts', 'export {};\n');
  const candidate = snapshot('Oversized candidate', base);
  const result = inspect(dir, 'develop', base, candidate, base);
  assert.equal(result.changedPaths.length, 3002);
  assert.deepEqual(result.policyPaths, ['tools/z-verifier.ts']);
  assert.equal(result.evaluation.scope, 'full');
  assert.notEqual(result.evaluation.proposedDigest, result.evaluation.policyDigest);
});

void test('C3 requires a unique merge base and detects protected target policy drift', t => {
  const { dir, write, snapshot, reset } = newRepo(t);
  write('docs/adr/line.md', 'Old text\n');
  const common = snapshot('Common base');
  write('docs/adr/line.md', 'Candidate text\n');
  const candidate = snapshot('Candidate', common);
  reset(common);
  write('.github/CODEOWNERS', '* @owner\n');
  const target = snapshot('Protected target moved', common);
  const result = inspect(dir, 'master', target, candidate, target);
  assert.deepEqual(result.policyPaths, []);
  assert.equal(result.evaluation.scope, 'none');
  assert.equal(result.evaluation.mergeBaseSha, common);
  assert.equal(result.evaluation.policyChanged, true);
  assert.equal(result.evaluation.policyDigest, result.evaluation.targetDigest);
  assert.notEqual(result.evaluation.targetDigest, result.evaluation.proposedDigest);
  const left = snapshot('First merge', target, candidate);
  const right = snapshot('Second merge', candidate, target);
  assert.throws(() => inspect(dir, 'master', left, right, target), /unique merge base/);
  write('.git/shallow', `${candidate}\n`);
  assert.throws(() => inspect(dir, 'master', target, candidate, target), /shallow Git repository/);
});

void test('policy digest covers mode, action pins and roster data from the protected revision', t => {
  const { dir, git, write, snapshot } = newRepo(t);
  write('.github/actions/local/action.yml', 'uses: action@1111111111111111111111111111111111111111\n');
  write('deploy/runner.sh', 'exit 0\n');
  write(policyPath, JSON.stringify({
    ...protectedPolicy,
    roster: protectedPolicy.roster.filter(gate => !pilotSlots.some(slot => slot === gate.slot)).map(gate =>
      gate.kind === 'tap' && gate.slot === 'integration-temporal-lifecycle' ? { ...gate, minimum: 29 } : gate),
  }));
  const base = snapshot('Protected target');
  const original = inspect(dir, 'develop', base, base, base).evaluation.policyDigest;

  git('update-index', '--chmod=+x', 'deploy/runner.sh');
  const modeTree = git('write-tree').toString().trimEnd();
  const mode = git('commit-tree', modeTree, '-p', base, '-m', 'Mode only').toString().trimEnd();
  const modeResult = inspect(dir, 'develop', base, mode, base);
  assert.deepEqual(modeResult.policyPaths, ['deploy/runner.sh']);
  assert.notEqual(modeResult.evaluation.proposedDigest, original);

  write('.github/actions/local/action.yml', 'uses: action@2222222222222222222222222222222222222222\n');
  const pin = snapshot('Updated action pin', base);
  assert.notEqual(inspect(dir, 'develop', base, pin, base).evaluation.proposedDigest, original);
  write(policyPath, policyBytes);
  const proposed = snapshot('Proposed Temporal pilot slots', pin);
  const shadow = inspect(dir, 'develop', base, proposed, base);
  assert.equal(shadow.policy.roster.length, 16);
  assert.equal(shadow.policy.roster.some(gate => pilotSlots.some(slot => slot === gate.slot)), false);
  assert.equal(shadow.evaluation.policyChanged, true);
  assert.notEqual(shadow.evaluation.proposedDigest, original);
  const active = inspect(dir, 'develop', proposed, proposed, proposed);
  assert.equal(active.policy.roster.length, 20);
  assert.deepEqual(active.policy, protectedPolicy);
  assert.notEqual(active.evaluation.rosterDigest, shadow.evaluation.rosterDigest);
});

void test('R03-SEC-01 proposed digest covers both brain-real harness trees', t => {
  const { write, snapshot, reset, dir } = newRepo(t);
  write('test/brain-real/matrix.test.ts', 'export {};\n');
  write('deploy/cognee/run-real.sh', 'exit 0\n');
  const base = snapshot('Protected brain harness');
  for (const path of ['test/brain-real/matrix.test.ts', 'deploy/cognee/run-real.sh']) {
    reset(base);
    write(path, `${readFileSync(join(dir, path), 'utf8')}# changed\n`);
    const candidate = snapshot(`Changed ${path}`, base);
    const result = inspect(dir, 'develop', base, candidate, base);
    assert.deepEqual(result.policyPaths, [path]);
    assert.notEqual(result.evaluation.proposedDigest, result.evaluation.policyDigest);
  }
});

for (const pin of ['TEMPORAL_SERVER_IMAGE', 'TEMPORAL_SCHEMA_IMAGE']) {
  void test(`TA2-F-02 binds ${pin} to the protected policy digest`, t => {
    const { dir, write, snapshot } = newRepo(t);
    const path = 'src/temporal/topology.ts';
    const content = readFileSync(join(root, path), 'utf8');
    const changed = content.replace(new RegExp(`(${pin} = '[^']+@sha256:)[a-f0-9]{64}`),
      (_, prefix: string) => prefix + '0'.repeat(64));
    assert.notEqual(changed, content);
    write(path, content);
    const base = snapshot('Protected Temporal pins');
    write(path, changed);
    const candidate = snapshot('Changed one Temporal pin', base);
    const { evaluation, policyPaths } = inspect(dir, 'develop', base, candidate, base);
    assert.notEqual(evaluation.proposedDigest, evaluation.policyDigest);
    assert.deepEqual(policyPaths, [path]);
    assert.equal(evaluation.policyChanged, true);
    assert.throws(() => requireUnchangedPolicy(evaluation), /policy changed/);
  });
}

// The Brain shard uses the scripted provider through the Activity fixture.
for (const path of ['test/brain/activity-fixture.ts', 'test/brain/reasoning-harness.ts', 'test/brain/scripted.ts']) {
  void test(`TA1-F-02 binds the Brain shard oracle ${path} to the policy digest`, t => {
    const { dir, write, snapshot } = newRepo(t);
    const content = readFileSync(join(root, path), 'utf8');
    write(path, content);
    const base = snapshot('Protected target');
    write(path, `${content}\n// Changed oracle\n`);
    const candidate = snapshot('Changed oracle', base);
    const { evaluation, changedPaths, policyPaths } = inspect(dir, 'develop', base, candidate, base);
    assert.deepEqual(changedPaths, [path]);
    assert.equal(evaluation.scope, 'full');
    assert.equal(evaluation.targetDigest, evaluation.policyDigest);
    t.diagnostic(`policyChanged=${evaluation.policyChanged} targetDigest=${evaluation.targetDigest} proposedDigest=${evaluation.proposedDigest}`);
    assert.equal(evaluation.policyChanged, true);
    assert.notEqual(evaluation.proposedDigest, evaluation.targetDigest);
    assert.deepEqual(policyPaths, [path]);
  });
}

// GOGO-82 T4: the image pin and everything that defines the image are policy, so any change needs Owner approval.
for (const path of [
  'tools/trusted-admission/guest-image.json',
  'tools/trusted-admission/guest-image/inputs.lock.json',
  'tools/trusted-admission/guest-image/build.sh',
  'tools/trusted-admission/guest-image/provision.sh',
  'tools/trusted-admission/guest-image/admission-supervisor.service',
  'tools/trusted-admission/guest-image/99-admission-ttyS1.rules',
  'tools/trusted-admission/guest-image/delegate.conf',
  'tools/trusted-admission/guest-image/lock.ts',
  '.github/workflows/guest-image-build.yml',
]) {
  void test(`GOGO-82 T4 binds ${path} to the policy digest`, t => {
    const { dir, write, snapshot } = newRepo(t);
    const content = readFileSync(join(root, path), 'utf8');
    write(path, content);
    const base = snapshot('Protected guest image');
    write(path, path.endsWith('guest-image.json')
      ? `${JSON.stringify({ url: 'https://images.example.test/admission-guest-20261122-0123456789ab.qcow2', sha256: 'c'.repeat(64) })}\n`
      : `${content}\n`);
    const candidate = snapshot('Changed guest image input', base);
    const { evaluation, changedPaths, policyPaths } = inspect(dir, 'develop', base, candidate, base);
    assert.deepEqual(changedPaths, [path]);
    assert.deepEqual(policyPaths, [path]);
    assert.equal(evaluation.policyChanged, true);
    assert.notEqual(evaluation.proposedDigest, evaluation.policyDigest);
    assert.throws(() => requireUnchangedPolicy(evaluation), /policy changed/);
  });
}

void test('inspect CLI emits JSON for a local Git repository and exits nonzero on invalid input', t => {
  const { dir, snapshot } = newRepo(t);
  const base = snapshot('Protected base');
  const args = ['--import', 'tsx', 'tools/trusted-admission.ts', 'inspect', join(dir, '.git'), 'develop', base, base];
  const result = spawnSync(process.execPath, [...args, base], { cwd: root, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /"scope": "full"/);
  const invalid = spawnSync(process.execPath, [...args, 'develop'], { cwd: root, encoding: 'utf8' });
  assert.equal(invalid.status, 1);
  assert.equal(invalid.stdout, '');
});

void test('S2 DoD 1 rejects forged scope=false in candidate workflow YAML', t => {
  const { dir, write, snapshot } = newRepo(t);
  const base = snapshot('Base');
  write('.github/workflows/ci.yml', 'jobs:\n  scope:\n    outputs:\n      v2: "false"\n      integration: "false"\n');
  write('src/runtime.ts', 'export const runtime = true;\n');
  const candidate = snapshot('Candidate workflow claims to skip all suites', base);
  const inspected = inspect(dir, 'develop', base, candidate, base);
  assert.equal(inspected.evaluation.scope, 'full');
  assert.equal(inspected.policy.roster.length, 20);
  assert.throws(() => requireUnchangedPolicy(inspected.evaluation), /policy changed/);
});

void test('S2 DoD 4 rejects the candidate roster and a substituted protected policy', t => {
  const { dir, write, snapshot } = newRepo(t);
  const base = snapshot('Base');
  const inactive = inspect(dir, 'develop', base, base, base);
  write(policyPath, JSON.stringify({ ...inactive.policy, roster: inactive.policy.roster.slice(0, 2) }));
  const candidate = snapshot('Candidate removes most shards', base);
  assert.throws(() => inspect(dir, 'develop', base, candidate, base), /minimum/);
  const substituted = inspect(dir, 'develop', base, base, candidate);
  assert.throws(() => requireUnchangedPolicy(substituted.evaluation), /differs from protected develop/);
});

void test('S4 docs-only scope: only root Markdown other than README, docs/adr and dev skip the roster', t => {
  // Live E2E on PR #106 (2026-11-22): docs/README.md is tier v2 and so needs the guest image pin.
  const cases = [
    ['CONTRIBUTING.md', 'none'], ['docs/adr/0002-workspace-and-ci.md', 'none'], ['dev/notes/plan.md', 'none'],
    ['README.md', 'v2'], ['docs/README.md', 'v2'], ['docs/trusted-admission-s4.md', 'v2'],
  ] as const;
  const { dir, write, snapshot, reset } = newRepo(t);
  for (const [path] of cases) write(path, '# Fixture\n');
  const base = snapshot('Common base');
  for (const [path, scope] of cases) {
    reset(base);
    write(path, '# Updated fixture\n');
    const head = snapshot(path, base);
    const { evaluation, policy } = inspect(dir, 'develop', base, head, base);
    assert.equal(evaluation.scope, scope, path);
    assert.equal(selectRoster(policy, evaluation.scope).length, scope === 'none' ? 0 : 3, path);
    const legacy = spawnSync(process.execPath, [join(root, 'tools/ci-scope.ts'), base, head], {
      cwd: dir, env: { ...process.env, GITHUB_OUTPUT: '' }, encoding: 'utf8',
    });
    assert.equal(legacy.stdout, `v2=${scope !== 'none'}\nintegration=false\n`, path);
  }
});

void test('#426 recovery requires a matching raise on each successive proposal', t => {
  const { dir, write, snapshot } = newRepo(t);
  const slot = 'integration-postgres-b-recovery';
  const gate = { slot, kind: 'tap', script: 'test:it:b:recovery', title: 'Recovery', requiredCases: ['original case'] };
  const policyFor = (minimum: number) => ({ ...protectedPolicy, roster: [protectedPolicy.roster[0], { ...gate, minimum }] });
  write(policyPath, JSON.stringify(policyFor(10)));
  let base = snapshot('Develop minimum 10');
  for (const count of [11, 12]) {
    const labels = Array.from({ length: count }, (_, i) => i === 0 ? 'original case' : `case ${i + 1}`);
    const tap = [`# Subtest: ${gate.title}`, ...labels.map((name, i) => `    ok ${i + 1} - ${name}`),
      `    1..${count}`, `ok 1 - ${gate.title}`, '1..1', `# tests ${count}`, '# fail 0', '# skipped 0', '# todo 0'].join('\n');
    write('src/runtime.ts', `export const cases = ${count};\n`);
    const unchanged = snapshot('Runtime-only change', base);
    const verify = (target: string, candidate: string) => {
      const { policy, evaluation } = inspect(dir, 'develop', target, candidate, target);
      assert.equal(evaluation.rosterDigest, rosterDigest(policy.roster));
      const effective = policy.roster.find(entry => entry.slot === slot)!;
      requireObservation(observeSuite(effective, tap), effective);
    };
    assert.throws(() => verify(base, unchanged), new RegExp(`raise .* ${count - 1} -> ${count}`));
    write(policyPath, JSON.stringify(policyFor(count)));
    const proposed = snapshot('Raise minimum with the extra test', base);
    verify(base, proposed);
    // A sibling branch without a policy edit inherits the newly merged minimum.
    verify(proposed, unchanged);
    base = proposed;
  }
});

void test('#480 inspect selects the protected PostgreSQL split and denies a candidate minimum decrease', t => {
  const { dir, write, snapshot } = newRepo(t);
  const expected = [
    ['integration-postgres-a-entry', 'test:it:a:entry', 12],
    ['integration-postgres-a', 'test:it:a', 202],
    ['integration-postgres-b-publication', 'test:it:b:publication', 11],
    ['integration-postgres-b-publication-reconcile', 'test:it:b:publication:reconcile', 9],
  ] as const;
  const base = snapshot('Protected PostgreSQL split');
  const select = (target: string, candidate: string) => {
    const { policy, evaluation } = inspect(dir, 'develop', target, candidate, target);
    assert.equal(evaluation.rosterDigest, rosterDigest(policy.roster));
    return policy.roster.flatMap(gate => gate.kind === 'tap' && expected.some(([slot]) => gate.slot === slot)
      ? [[gate.slot, gate.script, gate.minimum]] : []);
  };
  write('src/runtime.ts', 'export const changed = true;\n');
  const candidate = snapshot('Candidate after the split', base);
  assert.deepEqual(select(base, candidate), expected);
  for (const [slot] of expected) {
    write(policyPath, JSON.stringify({ ...protectedPolicy, roster: protectedPolicy.roster.map(gate =>
      gate.kind === 'tap' && gate.slot === slot ? { ...gate, minimum: gate.minimum - 1 } : gate) }));
    assert.throws(() => select(base, snapshot('Lower minimum', candidate)), new RegExp(`Proposed ${slot} minimum`));
  }
  const old = protectedPolicy.roster.filter(gate => ![expected[0][0], expected[3][0]].some(slot => slot === gate.slot))
    .map(gate => gate.kind === 'tap' && gate.slot === expected[1][0] ? { ...gate, minimum: 214 }
      : gate.kind === 'tap' && gate.slot === expected[2][0] ? { ...gate, minimum: 20 } : gate);
  write(policyPath, JSON.stringify({ ...protectedPolicy, roster: old }));
  const oldBase = snapshot('Protected unsplit roster');
  write(policyPath, policyBytes);
  const splitProposal = snapshot('Propose PostgreSQL split', oldBase);
  assert.throws(() => select(oldBase, splitProposal), /Proposed integration-postgres-a minimum must be at least 214/);
});

void test('#426 inspect rejects a lower recovery minimum before approval', t => {
  const { dir, write, snapshot } = newRepo(t);
  const base = snapshot('Protected policy');
  write(policyPath, JSON.stringify({ ...protectedPolicy, roster: protectedPolicy.roster.map(gate =>
    gate.kind === 'tap' && gate.slot === 'integration-postgres-b-recovery' ? { ...gate, minimum: gate.minimum - 1 } : gate) }));
  assert.throws(() => inspect(dir, 'develop', base, snapshot('Lower minimum', base), base), /minimum/);
});

for (const removing of [false, true]) {
  void test(`#426 inspect ${removing ? 'rejects replacing a protected pilot name' : 'accepts an additional pilot name'}`, t => {
    const { dir, write, snapshot } = newRepo(t);
    const base = snapshot('Protected pilot names');
    const pilotCases = [...(removing ? critiqueANames.slice(1) : critiqueANames), 'new pilot case'];
    write(policyPath, JSON.stringify({ ...protectedPolicy, roster: protectedPolicy.roster.map(entry =>
      entry.slot === critiqueASlot ? { ...entry, minimum: pilotCases.length, pilotCases } : entry) }));
    const candidate = snapshot('Proposed pilot list', base);
    const evaluate = () => inspect(dir, 'develop', base, candidate, base);
    if (removing) {
      assert.throws(evaluate, /protected pilot case/);
    } else {
      const gate = evaluate().policy.roster.find(entry => entry.slot === critiqueASlot)!;
      requireObservation(observeSuite(gate, pilotTap(pilotCases)), gate);
    }
  });
}

void test('#426 a new pilot slot enforces its named roster only after merge', t => {
  const { dir, write, snapshot } = newRepo(t);
  const base = snapshot('Protected slots');
  const slot = 'integration-temporal-pilot-next';
  const next = { slot, kind: 'tap', script: 'test:next', title: 'Next pilot', minimum: 1, pilotCases: ['first pilot'] };
  write(policyPath, JSON.stringify({ ...protectedPolicy, roster: [...protectedPolicy.roster, next] }));
  const merged = snapshot('Add a pilot slot', base);
  assert.equal(inspect(dir, 'develop', base, merged, base).policy.roster.some(entry => entry.slot === slot), false);
  const gate = inspect(dir, 'develop', merged, merged, merged).policy.roster.find(entry => entry.slot === slot)!;
  requireObservation(observeSuite(gate, pilotTap(next.pilotCases)), gate);
  assert.throws(() => observeSuite(gate, pilotTap(['replacement'])), /protected list/);
});

void test('#458 inspect keeps the protected pilot roster through both proposals', t => {
  const { dir, write, snapshot } = newRepo(t);
  const source = { ...historicalDispatchPlannerGate, pilotCases: [...historicalDispatchPlannerGate.pilotCases] };
  const destination = { ...historicalTransitionCloseGate, pilotCases: [...historicalTransitionCloseGate.pilotCases] };
  const splitCases = destination.pilotCases;
  assert.deepEqual(protectedPolicy.roster.find(gate => gate.slot === destination.slot), {
    ...destination, minimum: 13, pilotCases: [...transitionCloseNames],
  });
  const historicalPlanner = { ...source, script: 'test:temporal-pilot-planner-only:it', minimum: 16,
    pilotCases: [...legacyDispatchPlannerOnlyNames] };
  const split = protectedPolicy.roster.map(gate => gate.slot === destination.slot ? destination
    : gate.slot === source.slot ? historicalPlanner : gate);
  const staged = split.map(gate => gate.slot === source.slot ? source : gate);
  const original = staged.filter(gate => gate.slot !== destination.slot);
  write(policyPath, JSON.stringify({ ...protectedPolicy, roster: original }));
  const base = snapshot('Protected 28');
  write(policyPath, JSON.stringify({ ...protectedPolicy, roster: staged }));
  const stagedHead = snapshot('Propose 28 + 12', base);
  const staging = inspect(dir, 'develop', base, stagedHead, base);
  assert.deepEqual(staging.policy.roster, original);
  assert.throws(() => requireUnchangedPolicy(staging.evaluation), /policy changed/);

  write(policyPath, JSON.stringify({ ...protectedPolicy, roster: split }));
  const splitHead = snapshot('Propose 16 + 12', stagedHead);
  assert.throws(() => inspect(dir, 'develop', base, splitHead, base), /minimum must be at least 28/);
  const proposal = inspect(dir, 'develop', stagedHead, splitHead, stagedHead);
  assert.deepEqual(proposal.policy.roster, staged);
  assert.equal(proposal.evaluation.rosterDigest, rosterDigest(staged));
  assert.notEqual(proposal.evaluation.proposedDigest, proposal.evaluation.policyDigest);
  assert.throws(() => requireUnchangedPolicy(proposal.evaluation), /policy changed/);
  const activeSource = proposal.policy.roster.find(gate => gate.slot === source.slot)!;
  requireObservation(observeSuite(activeSource, pilotTap(historicalDispatchPlannerNames)), activeSource);
  assert.throws(() => observeSuite(activeSource, pilotTap(legacyDispatchPlannerOnlyNames)), /every expected top-level case/);

  const merged = inspect(dir, 'develop', splitHead, splitHead, splitHead);
  assert.deepEqual(merged.policy.roster, split);
  for (const gate of merged.policy.roster) {
    if (gate.slot === source.slot) requireObservation(observeSuite(gate, pilotTap(legacyDispatchPlannerOnlyNames)), gate);
    if (gate.slot === destination.slot) requireObservation(observeSuite(gate, pilotTap(splitCases)), gate);
  }

  write(policyPath, policyBytes);
  const telegramHead = snapshot('Add Telegram transition coverage', splitHead);
  const telegram = inspect(dir, 'develop', telegramHead, telegramHead, telegramHead);
  assert.deepEqual(telegram.policy.roster, protectedPolicy.roster);
  const telegramGate = telegram.policy.roster.find(gate => gate.slot === destination.slot)!;
  requireObservation(observeSuite(telegramGate, pilotTap(transitionCloseNames)), telegramGate);
  assert.throws(() => observeSuite(telegramGate, pilotTap(splitCases)), /every expected top-level case/);

  const missing = legacyDispatchPlannerOnlyNames.slice(1);
  for (const [reason, pilotCases] of [
    ['Missing original case', missing],
    ['Replacement case', [...missing, 'G5 pilot dispatches a replacement RUN']],
    ['Overlap with transition and close', [...missing, splitCases[0]]],
  ] as const) {
    write(policyPath, JSON.stringify({ ...protectedPolicy, roster: split.map(gate =>
      gate.slot === source.slot ? { ...gate, pilotCases } : gate) }));
    assert.throws(() => inspect(dir, 'develop', stagedHead, snapshot(reason, stagedHead), stagedHead),
      /minimum must be at least 28/, reason);
  }
  write(policyPath, JSON.stringify({ ...protectedPolicy, roster: split.map(gate =>
    gate.slot === source.slot ? { ...gate, pilotCases: [...missing, missing[0]] } : gate) }));
  assert.throws(() => inspect(dir, 'develop', stagedHead, snapshot('Duplicate planner case', stagedHead), stagedHead),
    /Duplicate pilot case/);
  write(policyPath, JSON.stringify({ ...protectedPolicy, roster: split.map(gate =>
    gate.slot === destination.slot ? { ...gate, script: 'test:temporal-pilot:it' } : gate) }));
  assert.throws(() => inspect(dir, 'develop', stagedHead, snapshot('Changed destination command', stagedHead), stagedHead),
    /minimum must be at least 28/);
  write(policyPath, JSON.stringify({ ...protectedPolicy, roster: split.map(gate =>
    gate.slot === source.slot ? { ...gate, script: source.script } : gate) }));
  assert.throws(() => inspect(dir, 'develop', stagedHead, snapshot('Changed retained planner command', stagedHead), stagedHead),
    /Proposed integration-temporal-pilot-dispatch-planner minimum must be at least 28/);
  write(policyPath, JSON.stringify({ ...protectedPolicy, roster: split.map(gate =>
    gate.slot === source.slot ? { ...gate, minimum: 15 } : gate) }));
  assert.throws(() => inspect(dir, 'develop', stagedHead, snapshot('Lower source minimum', stagedHead), stagedHead),
    /minimum must be at least 28/);
  write(policyPath, JSON.stringify({ ...protectedPolicy, roster: split.map(gate =>
    gate.kind === 'tap' && gate.slot === critiqueASlot ? { ...gate, minimum: 11 } : gate) }));
  assert.throws(() => inspect(dir, 'develop', stagedHead, snapshot('Lower critique minimum', stagedHead), stagedHead),
    /integration-temporal-pilot-critique-a minimum must be at least 12/);
  write(policyPath, JSON.stringify({ ...protectedPolicy, roster: staged.map(gate =>
    gate.slot === source.slot
      ? { ...gate, minimum: 29, pilotCases: [...historicalDispatchPlannerNames, 'G5 pilot resumes an approved dispatch after restart'] }
      : gate) }));
  const grown = snapshot('Protect a new pilot case before cutover', stagedHead);
  assert.throws(() => inspect(dir, 'develop', grown, splitHead, grown), /minimum must be at least 29/);
});

void test('#523 inspect accepts the staged partitions and runs the protected parent roster', t => {
  const { dir, git, write, snapshot, reset } = newRepo(t);
  const base = snapshot('Protected roster before #522');
  type TapGate = Extract<(typeof protectedPolicy.roster)[number], { kind: 'tap' }>;
  // Freeze the #522 proposal from eb70727 independently of the protected registry.
  const partitions: [TapGate, TapGate][] = [
    [
      {
        slot: 'integration-postgres-b-recovery-a',
        kind: 'tap',
        script: 'test:it:b:recovery:a',
        title: 'PostgreSQL G5 recovery A',
        minimum: 6,
        requiredCases: [
          '#415/A-02 Owner quarantine resolution requires trusted proof',
          '#473 execution entry diagnostics preserve PostgreSQL and SQLite boundaries',
          '#497 Owner releases a stopped claim after caller grant expiry',
        ],
      },
      {
        slot: 'integration-postgres-b-recovery-b',
        kind: 'tap',
        script: 'test:it:b:recovery:b',
        title: 'PostgreSQL G5 recovery B',
        minimum: 7,
        requiredCases: [
          '#415/A-05 abandon decision belongs to its Owner command',
          '#499 Owner releases pre-publish denials with zero publication effects',
        ],
      },
    ],
    [
      {
        slot: 'integration-temporal-pilot-dispatch-planner-a',
        kind: 'tap',
        script: 'test:temporal-pilot-dispatch-planner-a:it',
        title: 'Temporal G5 pilot dispatch and planner A',
        minimum: 10,
        pilotCases: [
          '#245 G5 approved pilot task reaches durable dispatchability',
          '#327 production dispatch preload keeps the off-host attempt bound through replay',
          '#384 G5 terminal policy projects abandon and cancellation through the Goal worker',
          '#331 G5 prepare binds a loopback planner settlement before critique',
          '#331 G5 Owner approval rejects a revoked planner grant snapshot',
          '#331 G5 restart retains an ambiguous planner reservation without a second call',
          '#331 G5 rejects a different served model before candidate custody',
          '#331 G5 credential and switch refusals happen before provider start',
          '#331 G5 restart settles a retained authenticated planner response once',
          '#374 G5 prepare grants a fresh turn to an old Goal',
        ],
      },
      {
        slot: 'integration-temporal-pilot-dispatch-planner-b',
        kind: 'tap',
        script: 'test:temporal-pilot-dispatch-planner-b:it',
        title: 'Temporal G5 pilot dispatch and planner B',
        minimum: 7,
        pilotCases: [
          '#382 Temporal replacement worker recovers claim and custody receipts',
          '#383 G5 material revision preserves the logical run and requires fresh approval',
          '#497 Owner closes an approved Goal before admission',
          '#383 G5 unrelated base movement preserves the approved revision',
          '#383 G5 forged base refresh cannot move the publish base',
          'F-06 G5 exported manifest denies out-of-scope workload changes',
          'G5 worker proof is denied on an upgraded deployment before explicit commission',
        ],
      },
    ],
    [
      {
        slot: 'integration-temporal-pilot-transition-close-a',
        kind: 'tap',
        script: 'test:temporal-pilot-transition-close-a:it',
        title: 'Temporal G5 pilot transition and close A',
        minimum: 6,
        pilotCases: [
          '#441 Owner transition preserves and completes the original pilot RUN',
          '#441 Owner transition rejects drift and serializes receipt commits',
          '#443 G5 publish denies a revoked verifier until the same tuple is signed again',
          '#450 pre-plan close rejects invalid Owner proof and Temporal lineage',
          '#450 pre-plan cancel waits for a slow worker with an expired grant',
          '#450 pre-plan cancel times out when the worker never polls',
        ],
      },
      {
        slot: 'integration-temporal-pilot-transition-close-b',
        kind: 'tap',
        script: 'test:temporal-pilot-transition-close-b:it',
        title: 'Temporal G5 pilot transition and close B',
        minimum: 7,
        pilotCases: [
          '#350 Telegram cutover preserves history and resumes one committed checkpoint',
          '#443 G5 publish denies an expired verifier until the same tuple is signed again',
          '#450 start_reasoning and pre-plan cancel serialize under the Goal lock',
          '#450 retry resumes a committed cancel before projection',
          '#450 retry waits for Temporal completion after finish_cancel commits',
          '#450 closes the old Goal before transitioning the approved RUN',
          '#450 pre-plan close refuses durable work and recovery at both steps',
        ],
      },
    ],
  ];
  const destinations = partitions.flat();
  const roster = protectedPolicy.roster.flatMap(gate =>
    partitions.find(([first]) => first.slot === `${gate.slot}-a`) ?? [gate]);
  function inspectProposal(reason: string, proposedRoster: typeof roster, protectedBase = base) {
    write(policyPath, JSON.stringify({ ...protectedPolicy, roster: proposedRoster }));
    return inspect(dir, 'develop', protectedBase, snapshot(reason, protectedBase), protectedBase);
  }

  const { evaluation, policy } = inspectProposal('Propose the three #522 partitions', roster);
  assert.equal(evaluation.scope, 'full');
  assert.equal(evaluation.policyChanged, true);
  const selected = selectRoster(policy, evaluation.scope);
  assert.deepEqual(selected, protectedPolicy.roster);
  assert.equal(evaluation.rosterDigest, rosterDigest(protectedPolicy.roster));
  assert.ok(destinations.every(destination => !selected.some(gate => gate.slot === destination.slot)));
  assert.ok(destinations.every(destination => !integrationShards.some(shard => shard.name === destination.slot)));

  // Run inspect from isolated protected checkouts while keeping the candidate declaration and roster identical.
  const registryPath = 'tools/ci-shards.ts';
  const declaredRegistry = readFileSync(join(root, registryPath), 'utf8');
  const undeclaredRegistry = declaredRegistry.replace('export const protectedIntegrationSplits', 'const allSplits') +
    "\nexport const protectedIntegrationSplits = allSplits.filter(({ destinations: [child] }) => child.splitFrom !== 'integration-postgres-b-recovery');\n";
  reset(base);
  write(registryPath, undeclaredRegistry);
  const undeclared = snapshot('Protected registry before staging PostgreSQL', base);
  write(registryPath, declaredRegistry);
  const declared = snapshot('Protected registry stages PostgreSQL', undeclared);
  write(policyPath, JSON.stringify({ ...protectedPolicy, roster }));
  const candidate = snapshot('Candidate declares and proposes the same partitions', undeclared);
  const checkout = join(dir, '.git/protected-runtime');
  cpSync(join(root, 'tools'), join(checkout, 'tools'), { recursive: true });
  writeFileSync(join(checkout, 'package.json'), '{"type":"module"}');
  symlinkSync(join(root, 'node_modules'), join(checkout, 'node_modules'));
  function inspectFromCheckout(control: string) {
    writeFileSync(join(checkout, registryPath), git('show', `${control}:${registryPath}`));
    return spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '--eval', `
      import { inspect } from './tools/trusted-admission/inspect.ts';
      const [dir, base, candidate] = process.argv.slice(1);
      console.log(JSON.stringify(inspect(dir, 'develop', base, candidate, base)));
    `, dir, control, candidate], { cwd: checkout, encoding: 'utf8' });
  }
  const candidateOnly = inspectFromCheckout(undeclared);
  assert.equal(candidateOnly.status, 1, candidateOnly.error?.message);
  assert.match(candidateOnly.stderr, /Proposed integration-postgres-b-recovery minimum must be at least 13/);
  const protectedDeclaration = inspectFromCheckout(declared);
  assert.equal(protectedDeclaration.status, 0, protectedDeclaration.stderr);
  const inspected = JSON.parse(protectedDeclaration.stdout) as ReturnType<typeof inspect>;
  assert.deepEqual(inspected.policy.roster, protectedPolicy.roster);
  assert.equal(inspected.evaluation.rosterDigest, rosterDigest(protectedPolicy.roster));
  reset(base);

  for (const [first, second] of partitions) {
    const parentSlot = first.slot.slice(0, -2);
    const parent = protectedPolicy.roster.find(gate => gate.slot === parentSlot);
    assert.ok(parent?.kind === 'tap');
    const error = new RegExp(`Proposed ${parentSlot} minimum must be at least ${parent.minimum}$`);
    const field = first.requiredCases !== undefined ? 'requiredCases' : 'pilotCases';
    const firstCases = first[field]!;
    const secondCases = second[field]!;
    for (const [reason, a, b] of [
      ['Lower combined minimum', { ...first, minimum: first.minimum - 1 }, second],
      ['Redistribute the minimum', { ...first, minimum: first.minimum - 1 }, { ...second, minimum: second.minimum + 1 }],
      ['Omit a case', { ...first, [field]: firstCases.slice(1) }, second],
      ['Swap cases', { ...first, [field]: [secondCases[0], ...firstCases.slice(1)] },
        { ...second, [field]: [firstCases[0], ...secondCases.slice(1)] }],
      ['Rename a destination', { ...first, slot: `${first.slot}-renamed` }, second],
      ['Change the destination script', { ...first, script: parent.script }, second],
      ['Change the destination title', { ...first, title: parent.title }, second],
    ] satisfies [string, TapGate, TapGate][]) {
      const modified = roster.map(gate => gate.slot === first.slot ? a : gate.slot === second.slot ? b : gate);
      assert.throws(() => inspectProposal(reason, modified), error, `${parentSlot}: ${reason}`);
    }

    const loweredParent = { ...parent, minimum: parent.minimum - 1 };
    assert.throws(() => inspectProposal('Retain the source at a lower minimum', [...roster, loweredParent]), error);

    const strongerParent = { ...parent, minimum: parent.minimum + 1 };
    write(policyPath, JSON.stringify({ ...protectedPolicy, roster: protectedPolicy.roster.map(gate =>
      gate.slot === parentSlot ? strongerParent : gate) }));
    const strongerBase = snapshot('Raise the protected parent minimum before cutover', base);
    assert.throws(() => inspectProposal('Propose a stale partition', roster, strongerBase),
      new RegExp(`Proposed ${parentSlot} minimum must be at least ${strongerParent.minimum}$`));
  }

  const lowered = roster.map(gate =>
    gate.kind === 'tap' && gate.slot === critiqueASlot ? { ...gate, minimum: 11 } : gate);
  assert.throws(() => inspectProposal('Lower the unrelated critique minimum', lowered),
    /Proposed integration-temporal-pilot-critique-a minimum must be at least 12/);
});

void test('#489 inspect binds a V2-only executor request to every V2 slot', t => {
  const { dir, write, snapshot } = newRepo(t);
  const unitSlots = ['integration-v2-unit-a', 'integration-v2-unit-b'];
  write(policyPath, JSON.stringify({ ...protectedPolicy, roster: protectedPolicy.roster.filter(gate => !unitSlots.includes(gate.slot)) }));
  write('README.md', '# Before\n');
  const previous = snapshot('Protected legacy policy');
  write(policyPath, policyBytes);
  const base = snapshot('Split proposal', previous);
  const shadow = inspect(dir, 'develop', previous, base, previous);
  const oldRequest = executorRequest({ ...shadow.evaluation, repositoryId: 1, pullRequest: 489 }, shadow.policy,
    { runId: 19, attempt: 1 }, 'a'.repeat(64));
  assert.equal(oldRequest.roster.length, 18);
  assert.ok(oldRequest.roster.every(gate => !unitSlots.includes(gate.slot)));
  assert.equal(gateCommand(oldRequest.roster[0]!, oldRequest.roster), 'check');

  write('README.md', '# After\n');
  const candidate = snapshot('V2-only change', base);
  const { evaluation, policy } = inspect(dir, 'develop', base, candidate, base);
  assert.equal(evaluation.scope, 'v2');
  const request = executorRequest({ ...evaluation, repositoryId: 1, pullRequest: 489 }, policy,
    { runId: 20, attempt: 1 }, 'a'.repeat(64));
  assert.equal(rosterDigest(request.roster), evaluation.rosterDigest);
  const output = execFileSync(process.execPath, [join(root, 'tools/ci-shards.ts')], {
    encoding: 'utf8', env: { ...process.env, GITHUB_OUTPUT: '' },
  });
  const matrix = JSON.parse(/^v2_matrix=(.+)$/m.exec(output)![1]!) as { include: { name: string; script: string }[] };
  assert.deepEqual(request.roster.map(({ slot }) => slot), ['v2', ...unitSlots]);
  assert.deepEqual(request.roster.map(gate => [gate.slot === 'v2' ? 'v2-verify' : gate.slot, gateCommand(gate, request.roster)]),
    matrix.include.map(({ name, script }) => [name, script]));

  const [a, b] = v2UnitShards;
  for (const shard of [a, b]) {
    const gate = request.roster.find(entry => entry.slot === shard.name);
    assert.ok(gate?.kind === 'tap');
    assert.equal(gate.skipped, shard.skipped, `${shard.name} request must bind skipped`);
    assert.deepEqual(gate.conditionalCases, shard.conditionalCases, `${shard.name} request must bind conditionalCases`);
    const changedSkips = request.roster.map(entry => entry === gate ? { ...gate, skipped: shard.skipped + 1 } : entry);
    assert.notEqual(rosterDigest(changedSkips), request.binding.rosterDigest);
  }
  const proposedA = { ...a, skipped: 50 };
  const proposedB = { ...b, conditionalCases: [...b.conditionalCases, 'New admission guest case'] };
  const withCounts = [proposedA, proposedB];
  const propose = (conditionalCases: readonly string[]) => {
    write(policyPath, JSON.stringify({ ...protectedPolicy, roster: protectedPolicy.roster.map(gate => {
      const unit = withCounts.find(entry => entry.name === gate.slot);
      return unit ? { ...gate, skipped: unit.skipped,
        conditionalCases: unit.name === b.name ? conditionalCases : unit.conditionalCases } : gate;
    }) }));
    return snapshot('Propose unit expectations', base);
  };
  const updated = inspect(dir, 'develop', base, propose(proposedB.conditionalCases), base);
  assert.throws(() => requireUnchangedPolicy(updated.evaluation), /Owner approval.*proposed digest/);
  assert.notEqual(updated.evaluation.proposedDigest, updated.evaluation.policyDigest);
  const nextRequest = executorRequest({ ...updated.evaluation, repositoryId: 1, pullRequest: 489 }, updated.policy,
    request.controller, request.nonce);
  assert.notEqual(nextRequest.binding.rosterDigest, request.binding.rosterDigest);
  assert.equal(nextRequest.binding.rosterDigest, rosterDigest(nextRequest.roster));
  const gateA = nextRequest.roster.find(gate => gate.slot === a.name);
  const gateB = nextRequest.roster.find(gate => gate.slot === b.name);
  assert.ok(gateA?.kind === 'tap' && gateB?.kind === 'tap');
  assert.equal(gateA.skipped, 50);
  assert.deepEqual(gateB.conditionalCases, proposedB.conditionalCases);
  requireObservation(observeSuite(gateA, unitTap(proposedA)), gateA);
  assert.throws(() => requireObservation(observeSuite(gateA, unitTap(a)), gateA), /skipped/);
  requireObservation(observeSuite(gateB, unitTap(proposedB)), gateB);
  for (const tap of [
    unitTap(proposedB, 2),
    unitTap(proposedB).replace(b.conditionalCases[0], b.conditionalCases[1]),
  ]) {
    assert.throws(() => requireObservation(observeSuite(gateB, tap), gateB), /guest passes/);
  }
  assert.throws(() => inspect(dir, 'develop', base, propose(b.conditionalCases.slice(1)), base), /protected conditional case/);
});
