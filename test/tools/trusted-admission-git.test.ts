import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { v2UnitShards } from '../../tools/ci-shards.ts';
import { unitTap } from './unit-tap-fixtures.ts';
import { executorRequest, gateCommand, hash, policyPath, policySchema, rosterDigest, selectRoster } from '../../tools/trusted-admission/contract.ts';
import { forwardsToSurvivor, gitBaseMeasurer, ledgerPath, readLedger, valueImports } from '../../tools/trusted-admission/retirement.ts';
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
  assert.equal(shadow.policy.roster.length, 18);
  assert.equal(shadow.policy.roster.some(gate => pilotSlots.some(slot => slot === gate.slot)), false);
  assert.equal(shadow.evaluation.policyChanged, true);
  assert.notEqual(shadow.evaluation.proposedDigest, original);
  const active = inspect(dir, 'develop', proposed, proposed, proposed);
  assert.equal(active.policy.roster.length, 22);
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
  assert.equal(inspected.policy.roster.length, 22);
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
    ['integration-postgres-a', 'test:it:a', 203],
    ['integration-postgres-b-publication', 'test:it:b:publication', 12],
    ['integration-postgres-b-publication-reconcile', 'test:it:b:publication:reconcile', 10],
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

void test('#554 a candidate PostgreSQL A baseline is a policy change bound to the proposed digest', t => {
  const { dir, write, snapshot, reset } = newRepo(t);
  const baselinePaths = ['tools/postgres-a-baseline/a.tap', 'tools/postgres-a-baseline/a-entry.tap'];
  for (const path of baselinePaths) write(path, readFileSync(join(root, path)));
  write('src/runtime.ts', 'export {};\n');
  const base = snapshot('Protected PostgreSQL A baselines');
  write('src/runtime.ts', 'export const changed = true;\n');
  const ordinary = inspect(dir, 'develop', base, snapshot('Ordinary candidate', base), base);
  assert.equal(ordinary.evaluation.policyChanged, false);
  assert.equal(ordinary.evaluation.proposedDigest, ordinary.evaluation.targetDigest);
  assert.doesNotThrow(() => requireUnchangedPolicy(ordinary.evaluation));
  const digests = new Set<string>();
  for (const path of baselinePaths) {
    reset(base);
    write(path, Buffer.concat([readFileSync(join(root, path)), Buffer.from('    ok 99 - \\#554 added case\n')]));
    const { evaluation, policyPaths } = inspect(dir, 'develop', base, snapshot('Baseline change', base), base);
    assert.deepEqual(policyPaths, [path]);
    assert.equal(evaluation.policyChanged, true);
    assert.notEqual(evaluation.proposedDigest, evaluation.targetDigest);
    digests.add(evaluation.proposedDigest);
    assert.throws(() => requireUnchangedPolicy(evaluation), /Owner approval of the proposed digest/);
  }
  assert.equal(digests.size, baselinePaths.length);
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
  const source = historicalDispatchPlannerGate;
  const destination = historicalTransitionCloseGate;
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
  assert.equal(proposal.evaluation.rosterDigest, rosterDigest(proposal.policy.roster));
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
  assert.equal(oldRequest.roster.length, 20);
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
  const proposedA = { ...a, skipped: a.skipped + 3 };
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
  assert.equal(gateA.skipped, proposedA.skipped);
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

void test('#558 inspect admits only the exact recovery cut-over to the protected resume slot', t => {
  const { dir, write, snapshot, reset } = newRepo(t);
  type Tap = Extract<(typeof protectedPolicy.roster)[number], { kind: 'tap' }>;
  // The stage-1 protected gates, fixed so the cut-over keeps proving its own admission after it merges.
  const kept = ['#415/A-02 Owner quarantine resolution requires trusted proof', '#415/A-05 abandon decision belongs to its Owner command'];
  const moved = [
    '#473 execution entry diagnostics preserve PostgreSQL and SQLite boundaries',
    '#497 Owner releases a stopped claim after caller grant expiry',
    '#499 Owner releases pre-publish denials with zero publication effects',
    '#538 G5 resumes the same run after pre-publish denial',
    '#545 G5 reissues expired caller grants without a deployment transition',
    '#544 G5 resumes a pre-#503 denial with Owner proof',
  ];
  const source: Tap = { slot: 'integration-postgres-b-recovery', kind: 'tap', script: 'test:it:b:recovery',
    title: 'PostgreSQL G5 recovery', minimum: 16, requiredCases: [...kept, ...moved] };
  const destination: Tap = { slot: 'integration-postgres-b-recovery-resume', kind: 'tap', script: 'test:it:b:recovery:resume',
    title: 'PostgreSQL G5 recovery resume', minimum: 6, requiredCases: moved };
  const reduced: Tap = { ...source, minimum: 10, requiredCases: kept };
  const find = (slot: string) => protectedPolicy.roster.find(gate => gate.slot === slot);
  const current = find(source.slot);
  assert.ok(current?.kind === 'tap');
  assert.deepEqual(current, current.minimum === source.minimum ? source : reduced);
  // #587 later raised the live resume slot by its own protected case; the cut-over itself stays the 6-case destination.
  const raised: Tap = { ...destination, minimum: 7,
    requiredCases: [...moved, '#587 G5 resumes the CP2 tuple after three renewals'] };
  assert.deepEqual(find(destination.slot), raised);
  const policyWith = (recovery: Tap, resume: Tap | undefined) => JSON.stringify({ ...protectedPolicy,
    roster: protectedPolicy.roster.flatMap(gate => gate.slot === source.slot ? [recovery]
      : gate.slot === destination.slot ? (resume ? [resume] : []) : [gate]) });
  const rosterOf = (recovery: Tap, resume: Tap | undefined) => policySchema.parse(JSON.parse(policyWith(recovery, resume))).roster;
  write(policyPath, policyWith(source, undefined));
  const original = snapshot('Protected 16 without resume');
  write(policyPath, policyWith(source, destination));
  const staged = snapshot('Stage the resume slot', original);
  assert.deepEqual(inspect(dir, 'develop', original, staged, original).policy.roster, rosterOf(source, undefined));

  write(policyPath, policyWith(reduced, destination));
  const cutHead = snapshot('Cut over to 10 + 6', staged);
  // Without the protected resume slot the lower minimum stays denied.
  assert.throws(() => inspect(dir, 'develop', original, cutHead, original), /recovery minimum must be at least 16/);
  const proposal = inspect(dir, 'develop', staged, cutHead, staged);
  assert.deepEqual(proposal.policy.roster, rosterOf(reduced, destination));
  assert.throws(() => requireUnchangedPolicy(proposal.evaluation), /policy changed/);
  const effective = proposal.policy.roster.find((gate): gate is Tap => gate.kind === 'tap' && gate.slot === source.slot)!;
  const tap = (labels: string[]) => [`# Subtest: ${effective.title}`,
    ...labels.map((label, i) => `    ok ${i + 1} - ${label}`), `    1..${labels.length}`, `ok 1 - ${effective.title}`,
    `# tests ${labels.length + 1}`, '# fail 0', '# skipped 0', '# todo 0'].join('\n');
  const others = Array.from({ length: 8 }, (_, i) => `recovery case ${i}`);
  requireObservation(observeSuite(effective, tap([...kept, ...others])), effective);
  assert.throws(() => requireObservation(observeSuite(effective, tap([...kept, ...others.slice(1)])), effective));

  const denied: [string, Tap, Tap | undefined][] = [
    ['Dropped required case', { ...reduced, requiredCases: kept.slice(1) }, destination],
    ['Dropped unnamed case', { ...reduced, minimum: 9 }, destination],
    ['Duplicated moved case', { ...reduced, requiredCases: [...kept, moved[0]!] }, destination],
    ['Duplicated kept case', { ...reduced, requiredCases: [...kept, kept[0]!] }, destination],
    ['Reordered kept cases', { ...reduced, requiredCases: [...kept].reverse() }, destination],
    ['Changed recovery command', { ...reduced, script: 'test:it:b' }, destination],
    ['Changed recovery title', { ...reduced, title: 'PostgreSQL G5 recovery core' }, destination],
    ['Missing resume slot', reduced, undefined],
    ['Altered resume cases', reduced, { ...destination, requiredCases: [...moved.slice(1), 'replacement case'] }],
    ['Reordered resume cases', reduced, { ...destination, requiredCases: [...moved].reverse() }],
    ['Altered resume command', reduced, { ...destination, script: 'test:it:b:recovery' }],
    ['Altered resume title', reduced, { ...destination, title: 'PostgreSQL G5 recovery resume cases' }],
  ];
  for (const [reason, recovery, resume] of denied) {
    write(policyPath, policyWith(recovery, resume));
    assert.throws(() => inspect(dir, 'develop', staged, snapshot(reason, staged), staged),
      /recovery minimum must be at least 16/, reason);
  }
  write(policyPath, policyWith(source, { ...destination, minimum: 7, requiredCases: [...moved, kept[0]!] }));
  const widened = snapshot('Resume names a kept case', staged);
  write(policyPath, policyWith({ ...source, minimum: 9, requiredCases: kept.slice(1) },
    { ...destination, minimum: 7, requiredCases: [...moved, kept[0]!] }));
  // The resume slot can only move cases it already names in the protected policy.
  assert.throws(() => inspect(dir, 'develop', staged, snapshot('Move through an unprotected resume edit', widened), staged),
    /recovery minimum must be at least 16/);

  // #578: the standing retirement rule. A V2 unit slot drops at most the counted cases of whole test files deleted with
  // a production module they import; the counts come from running each deleted file alone on the evaluated base, and the
  // append-only ledger keeps the names banned. Kept inside this test so the stage keeps the unit A and B counts.
  const blobOid = (bytes: string) => createHash('sha1').update(`blob ${Buffer.byteLength(bytes)}\0`).update(bytes).digest('hex');
  const slotB = 'integration-v2-unit-b';
  const unitB = find(slotB);
  assert.ok(unitB?.kind === 'tap' && unitB.skipped !== undefined && unitB.conditionalCases !== undefined);
  assert.deepEqual(readLedger(new Map([[ledgerPath, { mode: '100644', oid: '1'.repeat(40) }]]),
    () => readFileSync(join(root, ledgerPath))), (JSON.parse(readFileSync(join(root, ledgerPath), 'utf8')) as { retired: unknown[] }).retired);
  // Real data: while #577 has not landed, the closed-ports test imports the module it retires with.
  const liveTest = 'test/brain/closed-ports.test.ts';
  if (existsSync(join(root, liveTest))) {
    assert.ok(valueImports(liveTest, readFileSync(join(root, liveTest), 'utf8')).includes('src/brain/closed-ports.ts'));
  }

  const FROM = unitB.minimum;
  const activeB: Tap = { ...unitB };
  const prefix = 'V2_PG_IT=0 V2_G5_WORKSPACE_IT=0 V2_TEMPORAL_IT=0 V2_TEMPORAL_UNIT=0 node --import tsx --test --test-reporter=tap --test-concurrency=1';
  const [alpha, beta, gamma, delta] = ['test/brain/alpha.test.ts', 'test/brain/beta.test.ts', 'test/brain/gamma.test.ts', 'test/brain/delta.test.ts'];
  const deltaHelper = 'test/brain/delta-helper.ts';
  const cases = (names: string[], body = '') => names.map(name => `void test(${JSON.stringify(name)}, () => { ${body} });`).join('\n');
  const alphaModule = ['export const alpha = () => 1;', 'export function alphaTwice(value: number): number {',
    '  return value * 2 + alpha();', '}', "export const alphaLabel = 'alpha implementation';", ''].join('\n');
  const alphaSource = (more = '', module = '../../src/alpha.ts') => [
    "import { test } from 'node:test';", `import { alpha } from '${module}';`, "import type { Shared } from '../../src/shared.ts';",
    "import { registerExtra } from './alpha-extra.ts';", cases(['alpha one'], 'alpha();'),
    // 'alpha two' is registered by a helper: the base run credits it to the file that runs it.
    'registerExtra();', more, ''].join('\n');
  const sources: Record<string, string> = {
    [alpha]: alphaSource(),
    'test/brain/alpha-extra.ts': "import { test } from 'node:test';\nexport function registerExtra() { void test('alpha two', () => {}); }\n",
    [beta]: ["import { test } from 'node:test';", "import { beta } from '../../src/beta.ts';", cases(['beta one', 'beta two'], 'beta();'), ''].join('\n'),
    [gamma]: ["import { test } from 'node:test';", "import type { Shared } from '../../src/shared.ts';", cases(['gamma one', 'gamma two']), ''].join('\n'),
    'src/alpha.ts': alphaModule, 'src/beta.ts': 'export const beta = () => 2;\n',
    'src/shared.ts': 'export type Shared = number;\n',
    [delta]: ["import { test } from 'node:test';", "import { help } from './delta-helper.ts';", cases(['delta one'], 'help();'), ''].join('\n'),
    [deltaHelper]: 'export const help = () => 3;\n',
  };
  const command = (files: string[], runner = prefix) => [runner, ...files].join(' ');
  const packageJson = (files: string[], runner?: string) => JSON.stringify({ scripts: { 'test:v2:b': command(files, runner) } }, null, 2);
  const counted: Record<string, string[]> = { [alpha]: ['alpha one', 'alpha two'], [beta]: ['beta one', 'beta two'], [gamma]: ['gamma one', 'gamma two'],
    [delta]: ['delta one'] };
  const ledgerJson = (entries: object[]) => JSON.stringify({ version: 1, retired: entries });
  const entry = (file: string) => ({ slot: slotB, file, blob: blobOid(sources[file]!), cases: counted[file]! });
  const policyWithB = (b: Tap) => JSON.stringify({ ...protectedPolicy, roster: protectedPolicy.roster.map(gate => gate.slot === slotB ? b : gate) });
  const origin: { commit?: string } = {};
  const baseWith = (message: string, change: () => void = () => {}, parents: string[] = []) => {
    const from = parents[0] ?? origin.commit;
    if (from) reset(from);
    for (const [path, bytes] of Object.entries(sources)) write(path, bytes);
    write(policyPath, policyWithB(activeB));
    write('package.json', packageJson([alpha, beta, gamma, delta]));
    write(ledgerPath, ledgerJson([]));
    change();
    return snapshot(message, ...parents);
  };
  const retireBase = baseWith('#578 protected base with retirable files');
  origin.commit = retireBase;
  type Cut = { remove?: string[]; files?: string[]; b?: Tap; ledger?: object[]; runner?: string; extra?: () => void };
  const cut = (message: string, parent: string, { remove = [alpha, 'src/alpha.ts'], files = [beta, gamma, delta], b = { ...activeB, minimum: FROM - 2 },
    ledger = [entry(alpha)], runner, extra }: Cut = {}) => {
    reset(parent);
    for (const path of remove) rmSync(join(dir, path), { recursive: true, force: true });
    write('package.json', packageJson(files, runner));
    write(policyPath, policyWithB(b));
    write(ledgerPath, ledgerJson(ledger));
    extra?.();
    return snapshot(message, parent);
  };
  const admit = (head: string, base = retireBase, control = base) => inspect(dir, 'develop', base, head, control);
  const gateB = (policy: typeof protectedPolicy) => policy.roster.find((gate): gate is Tap => gate.kind === 'tap' && gate.slot === slotB)!;

  // GREEN: one file, the measured N (a helper-registered case included), proof and bans bound into the request digest.
  // A cold batch that runs out of time cannot publish or cache partial measurements.
  const fixtureScript = command([alpha, beta, gamma, delta]);
  assert.equal(gitBaseMeasurer(dir, retireBase, 1)(fixtureScript, [alpha, beta]), undefined);
  const measureSlots = gitBaseMeasurer(dir, retireBase);
  assert.deepEqual(measureSlots(fixtureScript, [alpha])?.get(alpha)?.counted, counted[alpha]);
  // Simulate time spent in the first slot. The next cold file cannot start a fresh controller budget.
  const later = Date.now() + 8 * 60_000;
  const clock = t.mock.method(Date, 'now', () => later);
  try {
    assert.equal(measureSlots(fixtureScript, [beta]), undefined);
  } finally {
    clock.mock.restore();
  }
  const alphaHead = cut('Retire alpha', retireBase);
  const alphaCut = admit(alphaHead);
  const alphaGate = gateB(alphaCut.policy);
  assert.deepEqual(alphaGate, { ...activeB, minimum: FROM - 2, retiredCases: ['alpha one', 'alpha two'],
    retirement: { from: FROM, to: FROM - 2, count: 2, measurementDigest: alphaGate.retirement!.measurementDigest,
      proofDigest: alphaGate.retirement!.proofDigest } });
  assert.throws(() => requireUnchangedPolicy(alphaCut.evaluation), /policy changed/);
  const request = executorRequest({ ...alphaCut.evaluation, repositoryId: 1, pullRequest: 577 }, alphaCut.policy, { runId: 21, attempt: 1 }, 'a'.repeat(64));
  assert.equal(rosterDigest(request.roster), alphaCut.evaluation.rosterDigest);
  // F-06: lowering by less than N (new cases added in the same PR) is admitted and binds N and the actual target.
  const partial = gateB(admit(cut('N-1', retireBase, { b: { ...activeB, minimum: FROM - 1 } })).policy);
  assert.deepEqual([partial.minimum, partial.retirement?.from, partial.retirement?.to, partial.retirement?.count], [FROM - 1, FROM, FROM - 1, 2]);
  const beyond = { ...partial, minimum: FROM - 3, retirement: { ...partial.retirement!, to: FROM - 3 } };
  assert.throws(() => rosterDigest(protectedPolicy.roster.map(gate => gate.slot === slotB ? beyond : gate)), /at most its counted cases/);
  // Another file with the same N yields a different proof and request digest.
  const betaCut = admit(cut('Retire beta', retireBase, { remove: [beta, 'src/beta.ts'], files: [alpha, gamma, delta], ledger: [entry(beta)] }));
  assert.equal(gateB(betaCut.policy).minimum, FROM - 2);
  assert.notEqual(gateB(betaCut.policy).retirement?.proofDigest, alphaGate.retirement?.proofDigest);
  assert.notEqual(betaCut.evaluation.rosterDigest, alphaCut.evaluation.rosterDigest);
  // GREEN: two files in one slot.
  const both = admit(cut('Retire alpha and beta', retireBase, { remove: [alpha, beta, 'src/alpha.ts', 'src/beta.ts'], files: [gamma, delta],
    b: { ...activeB, minimum: FROM - 4 }, ledger: [entry(alpha), entry(beta)] }));
  assert.deepEqual([gateB(both.policy).minimum, gateB(both.policy).retiredCases], [FROM - 4, ['alpha one', 'alpha two', 'beta one', 'beta two']]);
  // GREEN: a re-export whose target is deleted with it still proves the implementation is gone.
  const viaEntry = baseWith('Alpha imported through a re-export', () => {
    write('src/alpha-entry.ts', "export { alpha } from './alpha.ts';\n");
    write(alpha, alphaSource('', '../../src/alpha-entry.ts'));
  });
  const viaEntryLedger = [{ ...entry(alpha), blob: blobOid(alphaSource('', '../../src/alpha-entry.ts')) }];
  assert.equal(gateB(admit(cut('Retire alpha and its re-export', viaEntry, { remove: [alpha, 'src/alpha.ts', 'src/alpha-entry.ts'],
    ledger: viaEntryLedger }), viaEntry).policy).minimum, FROM - 2);
  const survivor = new Map([['src/shared.ts', { mode: '100644', oid: blobOid(sources['src/shared.ts']!) }]]);
  const forwards = (source: string) => forwardsToSurvivor('src/config.ts', source, survivor);
  assert.equal(forwards("import type { Shared } from './shared.ts'; export default { value: 1 } satisfies Shared;"), false);
  assert.equal(forwards("import { type Shared } from './shared.ts'; export type { Shared };"), false);
  assert.equal(forwards("export { type Shared } from './shared.ts';"), false);
  assert.equal(forwards("import { config as original } from './shared.ts'; export { original as default };"), true);
  assert.equal(forwards("import config from './shared.ts'; export default config;"), true);
  // GREEN: an ordinary PR under the stage rule gains no field and keeps the protected roster digest.
  reset(retireBase);
  write('README.md', '# Ordinary\n');
  const ordinary = admit(snapshot('Ordinary PR', retireBase));
  assert.deepEqual(gateB(ordinary.policy), activeB);

  // Runtime: the reduced gate rejects any record that still carries a banned name, header only included.
  const counts = { minimum: FROM - 2, skipped: activeB.skipped!, conditionalCases: activeB.conditionalCases! };
  requireObservation(observeSuite(alphaGate, unitTap(counts)), alphaGate);
  const withName = (line: string) => unitTap(counts).replace('ok 1 - case 1\n', line);
  for (const tap of [
    withName('ok 1 - alpha one\n'),
    withName('ok 1 - alpha two # TODO later\n'),
    unitTap(counts).replace(/^(ok \d+) - offline case # SKIP offline$/m, '$1 - alpha one # SKIP offline'),
    withName(['# Subtest: suite', '    ok 1 - alpha one', '    1..1', 'ok 1 - suite', '  ---', "  type: 'suite'", '  ...', ''].join('\n'))
      .replace('# suites 0', '# suites 1'),
    withName(['# Subtest: alpha one', '    ok 1 - case 1', '    1..1', 'ok 1 - case 1 wrapper', '  ---', "  type: 'suite'", '  ...', ''].join('\n'))
      .replace('# suites 0', '# suites 1'),
    withName('not ok 1 - alpha one\n'),
  ]) assert.throws(() => observeSuite(alphaGate, tap), /V2 unit TAP reports a retired case/);

  // GREEN (F-01): the next PR keeps the minimum without a policy edit and still carries the standing ban.
  reset(alphaHead);
  write('README.md', '# Next PR\n');
  const nextHead = snapshot('Next PR after the cut', alphaHead);
  const next = admit(nextHead, alphaHead);
  assert.deepEqual(gateB(next.policy), { ...activeB, minimum: FROM - 2, retiredCases: ['alpha one', 'alpha two'] });
  assert.throws(() => observeSuite(gateB(next.policy), withName('ok 1 - alpha one\n')), /retired case/);
  reset(alphaHead);
  write(policyPath, policyWithB({ ...activeB, minimum: FROM - 2, conditionalCases: [...activeB.conditionalCases!, 'alpha one'] }));
  assert.throws(() => admit(snapshot('Propose a retired conditional name', alphaHead), alphaHead), /protected list contains a retired case/i);
  // F-04: restoring the old test path outside the slot command exempts nothing.
  reset(alphaHead);
  write(alpha, sources[alpha]!);
  write('test/brain/alpha-extra.ts', sources['test/brain/alpha-extra.ts']!);
  assert.deepEqual(gateB(admit(snapshot('Restore the retired path', alphaHead), alphaHead).policy).retiredCases, ['alpha one', 'alpha two']);
  // GREEN: a second retirement on the new base appends to the ledger.
  const betaHead = cut('Retire beta after alpha', alphaHead, { remove: [beta, 'src/beta.ts'], files: [gamma, delta],
    b: { ...activeB, minimum: FROM - 4 }, ledger: [entry(alpha), entry(beta)] });
  const second = admit(betaHead, alphaHead);
  assert.deepEqual([gateB(second.policy).minimum, gateB(second.policy).retirement?.from], [FROM - 4, FROM - 2]);
  // GREEN: a branch behind the tip keeps its older ledger (no removal is read) and gets every standing ban of the target.
  const behind = admit(nextHead, betaHead);
  assert.deepEqual(gateB(behind.policy).retiredCases, ['alpha one', 'alpha two', 'beta one', 'beta two']);

  // A head without the ledger delta isolates the proof: with the guard removed the derived entry no longer matches the
  // empty ledger, so the assertion still fails, with the ledger error instead of the minimum error.
  const refused = (reason: string, head: string, base = retireBase, control = base) =>
    assert.throws(() => admit(head, base, control), new RegExp(`${slotB} minimum must be at least`), reason);
  const bare = (message: string, parent: string, options: Cut = {}) => cut(message, parent, { ledger: [], ...options });
  const alphaBare = bare('Retire alpha without the ledger delta', retireBase);
  assert.throws(() => admit(alphaBare), /ledger must append/);
  // RED: proof guards, each varied alone.
  refused('Production module survives', bare('Keep the module', retireBase, { remove: [alpha] }));
  refused('Unrelated module deleted', bare('Delete beta module', retireBase, { remove: [alpha, 'src/beta.ts'] }));
  refused('Type-only import is no witness', bare('Delete gamma and shared', retireBase, { remove: [gamma, 'src/shared.ts'], files: [alpha, beta, delta] }));
  refused('Module moved outside src/tools', bare('Move the module', retireBase, { extra: () => write('lib/alpha.ts', alphaModule) }));
  refused('Module renamed with edits', bare('Rename the module with edits', retireBase,
    { extra: () => write('src/impl/alpha-impl.ts', `${alphaModule}export const alphaNote = 'edited while moving';\n`) }));
  refused('Implementation appended to an existing module', bare('Fold alpha into beta', retireBase,
    { extra: () => write('src/beta.ts', sources['src/beta.ts']! + alphaModule) }));
  refused('Re-export of a surviving module', bare('Delete only the re-export', viaEntry, { remove: [alpha, 'src/alpha-entry.ts'] }), viaEntry);
  refused('One of two files has no witness', bare('Alpha with beta but beta module kept', retireBase, {
    remove: [alpha, beta, 'src/alpha.ts'], files: [gamma, delta], b: { ...activeB, minimum: FROM - 4 } }));
  refused('Only a test helper is a witness', bare('Delete delta and its helper', retireBase, { remove: [delta, deltaHelper], files: [alpha, beta, gamma],
    b: { ...activeB, minimum: FROM - 1 } }));
  refused('Directory at the test path', bare('Directory at test path', retireBase, { extra: () => write(`${alpha}/index.ts`, 'export {};\n') }));
  refused('Directory at the module path', bare('Directory at module path', retireBase, { extra: () => write('src/alpha.ts/index.ts', 'export {};\n') }));
  refused('Runner edited', bare('Edit the runner', retireBase, { runner: `${prefix} --test-timeout=1000` }));
  refused('Files reordered', bare('Reorder', retireBase, { files: [gamma, beta, delta] }));
  refused('Another file dropped', bare('Drop gamma too', retireBase, { files: [beta, delta] }));
  refused('Lowers by N + 1', cut('N+1', retireBase, { b: { ...activeB, minimum: FROM - 3 } }));
  refused('Changes skip', cut('Skip', retireBase, { b: { ...activeB, minimum: FROM - 2, skipped: activeB.skipped! - 1 } }));
  const altControl = baseWith('Control with another alpha blob', () => write(alpha, `${sources[alpha]}// edited\n`), [retireBase]);
  refused('Control tree differs', alphaBare, retireBase, altControl);
  const altBase = baseWith('Target tip with another alpha blob', () => write(alpha, `${sources[alpha]}// edited\n`), [retireBase]);
  refused('Target tree differs', alphaBare, altBase, retireBase);
  const altOrigin = baseWith('Origin with another alpha blob', () => write(alpha, `${sources[alpha]}// edited\n`));
  const restored = baseWith('Tip restores alpha', () => {}, [altOrigin]);
  refused('Merge-base tree differs', bare('Cut from the other origin', altOrigin), restored);
  // RED: the base measurement decides what counts (F-05), each property varied alone.
  for (const [reason, more] of [
    ['Measured skip', "void test('alpha skipped', { skip: 'offline' }, () => {});"],
    ['Measured failure', "void test('alpha fails', () => { throw new Error('broken'); });"],
    ['Protected label', cases([activeB.conditionalCases![0]!])],
    ['Protected registry label', cases(['#289 G5 attempt cancellation via Owner CLI and worker entry: running'])],
  ] as const) {
    const base = baseWith(reason, () => write(alpha, alphaSource(more)));
    refused(reason, bare(reason, base), base);
  }
  // RED: the ledger must append exactly the derived entries.
  assert.throws(() => admit(cut('Missing ledger entry', retireBase, { ledger: [] })), /ledger must append/);
  reset(alphaHead);
  write(ledgerPath, ledgerJson([]));
  assert.throws(() => admit(snapshot('Drop the ledger entry', alphaHead), alphaHead), /ledger must append/);
  reset(alphaHead);
  write(ledgerPath, ledgerJson([entry(alpha), entry(alpha)]));
  assert.throws(() => admit(snapshot('Claim alpha again', alphaHead), alphaHead), /ledger must append/);
  // RED: a candidate cannot declare the proof or the bans itself.
  assert.throws(() => policySchema.parse(JSON.parse(policyWithB(alphaGate))), /protected retirement rule/);
  assert.throws(() => admit(cut('Declares the proof', retireBase, { b: alphaGate })), /protected retirement rule/);
});
