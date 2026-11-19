import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { afterEach, describe, it } from 'node:test';
import { git, repoRoot, v1Repository } from '../tools/inputs.ts';

const project = resolve(import.meta.dirname, '..');
const root = repoRoot();
const tsx = import.meta.resolve('tsx');
const scratch = join(project, 'dist');
const directories: string[] = [];

afterEach(() => {
  for (const directory of directories.splice(0)) rmSync(directory, { recursive: true, force: true });
});

function temporaryDirectory(): string {
  mkdirSync(scratch, { recursive: true });
  const directory = mkdtempSync(join(scratch, 'guard-'));
  directories.push(directory);
  return directory;
}

function write(root: string, path: string, content: string): void {
  const target = join(root, path);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, content);
}

function fixture(name: string): string {
  return readFileSync(join(import.meta.dirname, 'fixtures', `${name}.txt`), 'utf8');
}

function invoke(tool: string, cwd: string, ...args: string[]) {
  const script = join(project, 'tools', `${tool}.ts`);
  const result = spawnSync(process.execPath, ['--import', tsx, script, ...args], { cwd, encoding: 'utf8' });
  if (result.error) throw result.error;
  return { status: result.status, output: result.stdout + result.stderr };
}

function requireFailure(tool: string, cwd: string, expected: string, ...args: string[]): void {
  const result = invoke(tool, cwd, ...args);
  assert.ok(result.output.includes(expected), `Expected output to include ${expected}\n${result.output}`);
  assert.equal(result.status, 1);
}

function stage(root: string, path: string, content: string): void {
  write(root, path, content);
  git(root, 'add', '--force', '--', path);
}

function languageFixture(): string {
  const directory = temporaryDirectory();
  git(directory, 'init', '--quiet', '--template=');
  stage(directory, 'tsconfig.json', readFileSync(join(project, 'tsconfig.json'), 'utf8'));
  stage(directory, 'src/probe.ts', fixture('strict-source'));
  return directory;
}

// The test runner tracks completion and failures for each registered test.
void describe('language-lock command', () => {
  void it('accepts a strict project with zero JavaScript', () => {
    const directory = languageFixture();
    const result = invoke('check-language', directory);
    assert.ok(result.output.includes('Tracked handwritten JavaScript and suffixless Node scripts: 0'), result.output);
    assert.equal(result.status, 0);
    assert.deepEqual(invoke('check-language', directory, '--release'), result);
  });

  for (const path of ['legacy.js', 'src/view.jsx', 'bin/execute.mjs', 'bin/execute.cjs']) {
    void it(`rejects tracked JavaScript at ${path}`, () => {
      const directory = languageFixture();
      stage(directory, path, fixture(path === 'legacy.js' ? 'legacy-js' : 'new-executable-js'));
      requireFailure('check-language', directory, `Unauthorized tracked JavaScript: ${path}`);
      requireFailure('check-language', directory, `Unauthorized tracked JavaScript: ${path}`, '--release');
    });
  }

  void it('F-08 rejects Node scripts without a JavaScript suffix', () => {
    const directory = languageFixture();
    const path = 'bin/execute';
    stage(directory, path, "console.log('Node');\n");
    requireFailure('check-language', directory, `Unauthorized tracked JavaScript: ${path}`);
    git(directory, 'update-index', '--chmod=+x', '--', path);
    requireFailure('check-language', directory, `Unauthorized tracked JavaScript: ${path}`);
    for (const shebang of ['#!/usr/bin/env node', '#!/usr/bin/env -S node --no-warnings', '#!/usr/bin/node', '#!node']) {
      stage(directory, path, `${shebang}\nconsole.log('Node');\n`);
      git(directory, 'update-index', '--chmod=-x', '--', path);
      write(directory, path, 'working-tree copy\n');
      requireFailure('check-language', directory, `Unauthorized tracked JavaScript: ${path}`, '--release');
    }
    stage(directory, path, '#!/bin/sh\nprintf "%s\\n" shell\n');
    git(directory, 'update-index', '--chmod=+x', '--', path);
    assert.equal(invoke('check-language', directory, '--release').status, 0);
    write(directory, path, '#!/usr/bin/env node\nconsole.log("unstaged Node");\n');
    requireFailure('check-language', directory, `Unauthorized tracked JavaScript: ${path}`);
  });

  void it('rejects an executable Node script with a non-JavaScript extension', () => {
    const directory = languageFixture();
    const path = 'bin/execute.other';
    write(directory, path, fixture('new-executable-js'));
    chmodSync(join(directory, path), 0o755);
    git(directory, 'add', '--', path);
    requireFailure('check-language', directory, `Unauthorized tracked JavaScript: ${path}`);
  });

  void it('uses effective compiler flags and rejects weakened overrides', () => {
    const directory = languageFixture();
    stage(directory, 'tsconfig.weakened.json', fixture('weak-tsconfig'));
    requireFailure('check-language', directory, 'tsconfig.weakened.json: noUncheckedIndexedAccess must be true');
  });

  void it('rejects emit outside the repository', () => {
    const directory = languageFixture();
    stage(directory, 'tsconfig.escape.json', '{"extends":"./tsconfig.json","compilerOptions":{"outDir":"../dist"}}');
    requireFailure('check-language', directory, 'tsconfig.escape.json: emit must go under a dist/ directory inside the repository');
  });

  for (const path of ['dist/probe.js', 'src/probe.js']) {
    void it(`rejects tracked emit at ${path}`, () => {
      const directory = languageFixture();
      stage(directory, path, fixture('tracked-emit'));
      requireFailure('check-language', directory, `Tracked emit: ${path}`);
    });
  }
});

void describe('ESLint command', () => {
  function lintFixture(name: string): string {
    const directory = temporaryDirectory();
    write(directory, 'tsconfig.json', readFileSync(join(project, 'tsconfig.json'), 'utf8'));
    write(directory, 'src/workflows/probe.ts', fixture(name));
    return directory;
  }

  void it('accepts strict workflow TypeScript', () => {
    const directory = lintFixture('strict-source');
    write(directory, 'src/workflows/entry.ts', "export { count } from './probe.ts';\n");
    const result = invoke('lint', directory, 'src/workflows');
    assert.equal(result.output, '');
    assert.equal(result.status, 0);
  });

  for (const [name, rule] of [
    ['suppression', '@typescript-eslint/ban-ts-comment'],
    ['workflow-io', '@typescript-eslint/no-restricted-imports'],
    ['unsafe-any', '@typescript-eslint/no-explicit-any'],
    ['unsafe-any', '@typescript-eslint/no-unsafe-return'],
  ] as const) {
    void it(`rejects ${name} using ${rule}`, () => {
      requireFailure('lint', lintFixture(name), rule, 'src/workflows/probe.ts');
    });
  }

  void it('rejects local runtime imports from a workflow outside the workflow tree', () => {
    const directory = lintFixture('strict-source');
    write(directory, 'src/probe.workflow.ts', "export { operation } from './io.ts';\n");
    write(directory, 'src/io.ts', "export const operation = (): string => 'host';\n");
    requireFailure('lint', directory, '@typescript-eslint/no-restricted-imports', 'src/probe.workflow.ts');
  });
});

void it('F-11 reuses only a completed V2 verification for the exact candidate SHA', async () => {
  const workflow = readFileSync(join(root, '.github/workflows/ci.yml'), 'utf8');
  assert.match(workflow, /branches: \[master, develop, 'feature\/GOGO-\*-v2-\*'\]/);
  assert.match(workflow, /cancel-in-progress: false/);
  assert.match(workflow, /if: steps\.receipt\.outputs\.reused != 'true'/);
  const { findCiReceipt } = await import('../tools/find-ci-receipt.ts');
  const sha = 'a'.repeat(40);
  const verification = `Verify and build V2 (${sha})`;
  const runs = [5, 4, 3, 2, 1].map(id => ({ id, head_sha: id === 4 ? 'b'.repeat(40) : sha }));
  const outcomes = [
    { name: 'v2', conclusion: null, steps: [{ name: verification, conclusion: null }] },
    { name: 'v2', conclusion: 'success', steps: [{ name: verification, conclusion: 'success' }] },
    { name: 'v2', conclusion: 'success', steps: [{ name: verification, conclusion: 'skipped' }] },
    { name: 'v2', conclusion: 'failure', steps: [{ name: verification, conclusion: 'success' }] },
    { name: 'v2', conclusion: 'success', steps: [{ name: verification, conclusion: 'success' }] },
  ];
  const inspected: number[] = [];
  const request: typeof fetch = (input) => {
    const url = new URL(input instanceof Request ? input.url : input);
    if (url.pathname.endsWith('/workflows/ci.yml/runs')) {
      assert.equal(url.searchParams.get('head_sha'), sha);
      return Promise.resolve(Response.json({ workflow_runs: runs }));
    }
    const runId = Number(/\/runs\/(\d+)\/jobs$/.exec(url.pathname)?.[1]);
    assert.ok(runId > 0, url.pathname);
    inspected.push(runId);
    return Promise.resolve(Response.json({ jobs: [outcomes[5 - runId]] }));
  };
  const find = () => findCiReceipt('https://api.github.com', 'org/repo', 'token', sha, request);
  assert.equal(await find(), 1);
  assert.deepEqual(inspected, [5, 3, 2, 1]);
  runs.pop();
  assert.equal(await find(), null);
});

void describe('register command', () => {
  function recordsFixture(): string {
    const directory = temporaryDirectory();
    cpSync(join(root, 'docs'), join(directory, 'docs'), { recursive: true });
    return directory;
  }

  void it('reconciles the frozen records without Git metadata or V1 objects', () => {
    const result = invoke('check-registers', recordsFixture());
    assert.ok(result.output.includes('40 issues, 333 checkboxes, 1253 assertions'), result.output);
    assert.ok(result.output.includes('Epic #1 roll-up passed. 40 task checkboxes.'), result.output);
    assert.ok(result.output.includes('407 paths, 32 open issues, 638 rows'), result.output);
    assert.ok(result.output.includes('7 commits through b5dd21b'), result.output);
    assert.equal(result.status, 0);
  });

  void it('F-10 requires the delta register to cover the pinned V1 commits', () => {
    const directory = recordsFixture();
    const path = 'docs/v1-delta-register.md';
    const original = readFileSync(join(directory, path), 'utf8');
    const issue = `| ${v1Repository}#219 `;
    const missing = original.split('\n').filter((line) => !line.startsWith(issue)).join('\n');
    assert.notEqual(missing, original);
    write(directory, path, missing);
    requireFailure('check-registers', directory, 'V1 delta commits: missing [b5dd21b');
    write(directory, path, original.replace(issue, `| ${v1Repository}#215 `));
    requireFailure('check-registers', directory, 'Invalid V1 delta row');
  });

  void it('rejects a break in the pinned V1 first-parent history', () => {
    const directory = recordsFixture();
    const path = 'docs/inputs/v1-first-parent.json';
    const original = readFileSync(join(directory, path), 'utf8');
    write(directory, path, original.replace(/"first_parent": "[a-f0-9]{40}"/, `"first_parent": "${'a'.repeat(40)}"`));
    requireFailure('check-registers', directory, 'Incomplete first-parent V1 history');
  });

  void it('rejects drift in the Epic roll-up snapshot', () => {
    const directory = recordsFixture();
    const path = 'docs/inputs/issues/1.json';
    const original = readFileSync(join(directory, path), 'utf8');
    write(directory, path, original.replace('[ ] #2 — V2-001', '[x] #2 — V2-001'));
    requireFailure('check-registers', directory, '#1: raw issue snapshot digest disagrees');
  });

  void it('rejects drift in the pinned V1 file modes', () => {
    const directory = recordsFixture();
    const path = 'docs/inputs/v1-tree.json';
    const original = readFileSync(join(directory, path), 'utf8');
    write(directory, path, original.replace('"100644"', '"100755"'));
    requireFailure('check-registers', directory, 'Pinned V1 tree snapshot digest disagrees');
  });

  void it('requires a local V1 clone for the delta advisory', () => {
    requireFailure('advise-v1-deltas', recordsFixture(), 'Usage: npm run advise:v1-deltas -- <local-v1-clone>');
  });

  const mutations = [
    ['missing source box', / {8}\{\n {10}"issue": "#2",[\s\S]*?^ {8}\},\n/m, '', '#2 checkbox coverage: missing'],
    ['duplicate source box', / {8}\{\n {10}"issue": "#2",[\s\S]*?^ {8}\},\n/m, '$&$&', '#2 registered checkboxes: duplicate'],
    ['wrong checkbox wording', 'Reviewed ADR, V1 parity matrix', 'Changed ADR, V1 parity matrix', 'checkbox wording'],
    ['orphan assertion', '#2:Acceptance criteria / 1.01', '#2:Other heading / 1.01', 'invalid assertion ID for parent'],
    ['unowned assertion', '"accountable_task": "V2-001"', '"accountable_task": ""', 'accountable_task'],
    ['multiple gate tags', '"gate": "core"', '"gate": ["core", "M"]', 'Invalid option'],
    ['unscoped drill issue', /"drill:#\d+(?:\/#\d+)*"/, '"drill:#42"', 'unknown prerequisite drill:#42'],
    ['wrong registered DAG', '"depends_on": []', '"depends_on": ["V2-002"]', '#2 registered DAG'],
    ['core record evidence', '"receipt:ADR-DISPOSITIONS-PM-ARCHITECT-SECURITY-OWNER"', '"receipt:V2-027.M"', 'core cannot require receipt:V2-027.M'],
  ] as const;

  for (const [name, target, replacement, expected] of mutations) {
    void it(`rejects ${name}`, () => {
      const directory = recordsFixture();
      const path = 'docs/ac-register.json';
      const original = readFileSync(join(directory, path), 'utf8');
      const changed = original.replace(target, replacement);
      assert.notEqual(changed, original);
      write(directory, path, changed);
      requireFailure('check-registers', directory, expected);
    });
  }

  void it('rejects missing parity coverage for a tracked file', () => {
    const directory = recordsFixture();
    const path = 'docs/parity/v1-parity-inventory.json';
    const original = readFileSync(join(directory, path), 'utf8');
    const changed = original.replace(/ {4}\{\n {6}"id": "V1\/\.github\/workflows\/ci\.yml\/01",[\s\S]*?^ {4}\},\n/m, '');
    assert.notEqual(changed, original);
    write(directory, path, changed);
    requireFailure('check-registers', directory, 'V1 parity source coverage: missing [.github/workflows/ci.yml]');
  });
});
