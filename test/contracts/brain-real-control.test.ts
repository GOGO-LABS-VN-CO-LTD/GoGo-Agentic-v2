import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const workflow = readFileSync(new URL('../../.github/workflows/brain-real.yml', import.meta.url), 'utf8');
const deploy = new URL('../../deploy/cognee/', import.meta.url);

void test('brain-real uses the workflow SHA checkout to execute the host driver', () => {
  const job = workflow.split(/^  brain-real:\s*$/m)[1];
  assert.ok(job);
  assert.match(job, /^        id: control\r?\n        with:\r?\n          ref: \$\{\{ github\.sha \}\}\r?\n          path: control\r?$/m);
  const step = job.match(/^        id: suite\r?\n((?: {8,}.*\r?\n)+)/m)?.[1];
  assert.ok(step);
  assert.match(step, /^        working-directory: control\r?$/m);
  assert.match(step, /^        run: bash deploy\/cognee\/run-real\.sh\r?$/m);
});

void test('brain-real preflight rejects missing or symlinked suite files at the candidate ref', t => {
  const step = workflow.match(/^        id: candidate-suite\r?\n((?: {8,}.*\r?\n)+)/m)?.[1];
  assert.ok(step);
  assert.match(step, /^        if: steps\.candidate\.outputs\.operation == 'real'\r?$/m);
  const script = step.split(/^        run: \|\r?$/m)[1];
  assert.ok(script);

  const cwd = mkdtempSync(join(tmpdir(), 'brain-real-preflight-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const candidate = join(cwd, 'candidate');
  const suite = join(candidate, 'test', 'brain-real');
  const summary = join(cwd, 'summary');
  mkdirSync(suite, { recursive: true });
  const git = (...args: string[]) => execFileSync('git', ['-C', candidate, '-c', 'core.symlinks=true', ...args], {
    encoding: 'utf8',
  }).trim();
  git('init', '-q', '--template=');
  const run = () => spawnSync('bash', ['-e', '-c', script], {
    cwd, encoding: 'utf8',
    env: { ...process.env, CANDIDATE_SHA: git('write-tree'), GITHUB_STEP_SUMMARY: summary },
  });

  const missing = run();
  assert.ifError(missing.error);
  assert.equal(missing.status, 1, missing.stderr);
  assert.match(readFileSync(summary, 'utf8'), /^BLOCKED: Candidate .*\(test\/brain-real\/matrix\.test\.ts\)\.$/m);

  writeFileSync(join(suite, 'matrix.test.ts'), 'throw new Error("Preflight must not execute this file");');
  writeFileSync(join(suite, 'provider.ts'), '');
  symlinkSync('provider.ts', join(suite, 'registry.ts'));
  git('add', '--', 'test/brain-real');
  const symlinked = run();
  assert.ifError(symlinked.error);
  assert.equal(symlinked.status, 1, symlinked.stderr);
  assert.match(symlinked.stderr, /^BLOCKED: Candidate .*\(test\/brain-real\/registry\.ts\)\.$/m);

  rmSync(join(suite, 'registry.ts'));
  writeFileSync(join(suite, 'registry.ts'), '');
  git('add', '--', 'test/brain-real/registry.ts');
  const complete = run();
  assert.ifError(complete.error);
  assert.equal(complete.status, 0, complete.stderr);
});

void test('brain-real host scripts parse in Bash without executing Docker', () => {
  for (const name of ['run-real.sh', 'cleanup-real.sh']) {
    const result = spawnSync('bash', ['-n', fileURLToPath(new URL(name, deploy))], { encoding: 'utf8' });
    assert.ifError(result.error);
    assert.equal(result.status, 0, `${name}\n${result.stdout}${result.stderr}`);
  }
});

void test('brain-real evidence validator regressions pass without host or Docker access', () => {
  const suite = fileURLToPath(new URL('validate-real-evidence_test.py', deploy));
  const result = spawnSync('python3', ['-IB', suite], { encoding: 'utf8' });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stdout + result.stderr);
});
