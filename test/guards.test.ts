import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { afterEach, describe, it } from 'node:test';
import { z } from 'zod';
import { registerSchema } from '../tools/check-ac.ts';
import { readDeltaRegister } from '../tools/check-parity.ts';
import { classify } from '../tools/ci-scope.ts';
import { integrationShards } from '../tools/ci-shards.ts';
import { git, offlineGitEnv, readJson, repoRoot, v1Repository } from '../tools/inputs.ts';
import { historyPath, readV1History } from '../tools/v1-history.ts';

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

void describe('CI scope', () => {
  const none = { v2: false, integration: false };
  const v2 = { v2: true, integration: false };
  const all = { v2: true, integration: true };

  void it('classifies each path independently and uses the widest scope for a mixed diff', () => {
    const cases = [
      [none, ['docs/adr/0002-workspace-and-ci.md', 'dev/handoffs/note.md', 'CHANGELOG.md']],
      [v2, ['README.md', '.hidden.md', 'docs/adr/nested/DIST/note.md', 'docs/ac-register.json', 'docs/inputs/approved-dag.txt', 'docs/parity/v1-parity-inventory.md',
        'docs/adr/helper.ts', 'test/guards.test.ts', 'test/reasoning/core.test.ts', 'test/contracts/wire.test.ts',
        'tools/check-ac.ts', 'tools/inputs.ts', 'tools/lint.ts', 'eslint.config.ts']],
      [all, ['.github/workflows/brain-real.yml', 'tools/ci-scope.ts', 'src/worker.ts', 'migrations/0001_identity.sql',
        'deploy/reasoning/README.md', 'test/integration/postgres.test.ts', 'test/persistence/persistence.test.ts',
        'test/temporal/workflow.test.ts', 'test/launcher/agent.test.ts', 'test/fixtures/critique.ts',
        'package.json', 'package-lock.json', '.nvmrc', '.dockerignore', 'tsconfig.build.json', 'test/tsconfig.json',
        'Dockerfile', 'Dockerfile.dev', 'worker.Dockerfile', 'tools/ci-shards.ts', 'tools/find-ci-receipt.ts', 'tools/reasoning-images.ts',
        'test/contracts/fixtures.ts', 'test/reasoning/codex-sample.ts', 'test/reasoning/stub-agent.ts',
        'test/reasoning/new-helper.ts', 'dev/helper.js', 'dev/helper.ts', 'unknown/path.txt', 'src-old/worker.ts']],
    ] as const;
    for (const [expected, paths] of cases) {
      for (const path of paths) assert.deepEqual(classify([path], () => true), expected, path);
    }
    assert.deepEqual(classify(['docs/adr/decision.md']), v2);
    assert.deepEqual(classify(['docs/adr/decision.md', 'README.md'], () => true), v2);
    assert.deepEqual(classify(['README.md', 'docs/adr/decision.md', 'src/worker.ts'], () => true), all);
  });

  void it('fails open for an empty diff or more than 3,000 paths', () => {
    const paths = Array.from({ length: 3_000 }, (_, index) => `docs/adr/note-${index}.md`);
    assert.deepEqual(classify([]), all);
    assert.deepEqual(classify(paths, () => true), none);
    assert.deepEqual(classify([...paths, 'README-note.md'], () => true), all);
  });

  void it('checks paths, blobs and modes from both sides of a three-dot Git diff', () => {
    const directory = temporaryDirectory();
    git(directory, 'init', '--quiet', '--template=');
    git(directory, 'config', 'diff.renames', 'true');
    const commit = (message: string): string => {
      git(directory, '-c', 'user.name=CI Scope', '-c', 'user.email=ci@example.test',
        'commit', '--quiet', '--no-gpg-sign', '-m', message);
      return git(directory, 'rev-parse', 'HEAD').trim();
    };
    stage(directory, 'dev/dist/note.md', 'Old note.\n');
    stage(directory, 'dev/.md', 'Old note.\n');
    stage(directory, 'dev/script.md', 'Original documentation.\n');
    stage(directory, 'src/old.md', 'Moved out of src.\n');
    stage(directory, 'docs/adr/old.md', 'Moved into src.\n');
    stage(directory, 'docs/register.md', 'Deleted by the PR.\n');
    stage(directory, 'docs/adr/shebang.md', '#!/usr/bin/env node\nconsole.log(1);\n');
    stage(directory, 'docs/adr/mode.md', 'Mode-only change.\n');
    stage(directory, 'docs/adr/executable.md', 'Executable in the ancestor.\n');
    chmodSync(join(directory, 'docs/adr/executable.md'), 0o755);
    git(directory, 'update-index', '--chmod=+x', '--', 'docs/adr/executable.md');
    stage(directory, 'docs/adr/space and\nnewline.md', 'Original documentation.\n');
    const ancestor = commit('Common ancestor');
    stage(directory, 'src/base-only.ts', 'export {};\n');
    const base = commit('Advance base only');

    const output = join(directory, 'github-output');
    const script = join(project, 'tools', 'ci-scope.ts');
    const detect = (head: string, expected: typeof all): string => {
      writeFileSync(output, '');
      const result = spawnSync(process.execPath, [script, base, head], {
        cwd: directory, env: { ...offlineGitEnv, GITHUB_OUTPUT: output }, encoding: 'utf8',
      });
      assert.equal(result.status, 0, result.stderr);
      assert.equal(readFileSync(output, 'utf8'), `v2=${expected.v2}\nintegration=${expected.integration}\n`);
      return result.stderr;
    };

    git(directory, 'checkout', '--quiet', '--detach', ancestor);
    stage(directory, 'docs/adr/space and\nnewline.md', 'Documentation only.\n');
    detect(commit('Documentation on PR head'), none);
    git(directory, 'rm', '--quiet', 'docs/adr/old.md');
    detect(commit('Delete an ADR'), v2);
    git(directory, 'checkout', '--quiet', '--detach', ancestor);
    git(directory, 'rm', '--quiet', 'docs/register.md');
    detect(commit('Delete a V2 path'), v2);
    git(directory, 'mv', 'src/old.md', 'docs/adr/new.md');
    detect(commit('Rename a source file into ADRs'), all);
    git(directory, 'checkout', '--quiet', '--detach', ancestor);
    git(directory, 'mv', 'docs/adr/old.md', 'src/new.md');
    detect(commit('Rename an ADR into source'), all);

    for (const [path, content, expected] of [
      ['dev/dist/note.md', 'Documentation only.\n', v2],
      ['dev/.md', 'console.log(1);\n', v2],
      ['dev/added.md', 'New documentation.\n', v2],
      ['dev/helper.js', 'console.log(1);\n', all],
      ['docs/adr/helper.ts', 'export {};\n', v2],
      ['dev/script.md', '#!/usr/bin/env node\nconsole.log(1);\n', v2],
      ['docs/adr/shebang.md', 'Now plain Markdown.\n', v2],
    ] as const) {
      git(directory, 'checkout', '--quiet', '--detach', ancestor);
      stage(directory, path, content);
      detect(commit(`Change ${path}`), expected);
    }
    for (const [mode, path] of [['+x', 'docs/adr/mode.md'], ['-x', 'docs/adr/executable.md']] as const) {
      git(directory, 'checkout', '--quiet', '--detach', ancestor);
      chmodSync(join(directory, path), mode === '+x' ? 0o755 : 0o644);
      git(directory, 'update-index', `--chmod=${mode}`, '--', path);
      detect(commit(`Set ${mode} on ${path}`), v2);
    }

    const diagnostic = /CI scope could not be computed\. Running all checks\./;
    assert.doesNotMatch(detect(ancestor, all), diagnostic);
    assert.match(detect('f'.repeat(40), all), diagnostic);
  });
});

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

  for (const flags of [[], ['--release']]) {
    void it(`F-08 classifies interpreter lines in ${flags[0] ?? 'normal'} mode`, () => {
      const directory = languageFixture();
      const cases = [
        ['direct-node', '#!/usr/local/bin/node --no-warnings', true],
        ['split-node', '#!/usr/bin/env -S node --no-warnings', true],
        ['assigned-node', '#!/usr/bin/env -S NODE_OPTIONS=--no-warnings node', true],
        ['quoted-values', '#!/usr/bin/env -S -i LABEL="two words" EMPTY= "/opt/js bin/nodejs"', true],
        ['unset', '#!/usr/bin/env -S -u NODE_OPTIONS -- /opt/bin/node', true],
        ['bundled', '#!/usr/bin/env -iS -iuNODE_OPTIONS bun run', true],
        ['plain-env-options', '#!/usr/bin/env -i -u DEBUG node', true],
        ['nested-split', "#!/usr/bin/env -S -S 'NODE_ENV=test node --no-warnings'", true],
        ['long-options', '#!/usr/bin/env --split-string=--unset=DEBUG -- nodejs', true],
        ['escaped-separator', '#!/usr/bin/env -S LABEL=test\\_node', true],
        ['attached-split', '#!/usr/bin/env -Sdeno run', true],
        ['tsx', '#!/usr/bin/env tsx', true],
        ['shell', '#!/bin/sh node', false],
        ['node-as-argument', '#!/usr/bin/env -S LABEL=node python node', false],
        ['node-as-option-value', '#!/usr/bin/env -S -iu node sh', false],
        ['similar-name', '#!/usr/bin/env -S /opt/node/bin/node-helper', false],
        ['missing-program', '#!/usr/bin/env -S -u node', false],
        ['second-line', '#!/usr/bin/env -S\nnode', false],
      ] as const;
      for (const [name, line] of cases) stage(directory, `bin/${name}`, `${line}\n`);
      const result = invoke('check-language', directory, ...flags);
      const rejected = result.output.trim().split('\n').filter(line => line.startsWith('Unauthorized tracked JavaScript: '));
      const expected = cases.filter(([, , isJs]) => isJs).map(([name]) => `Unauthorized tracked JavaScript: bin/${name}`);
      assert.deepEqual(rejected.sort(), expected.sort());
      assert.equal(result.status, 1);
    });
  }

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

  void it('allows skipLibCheck only with first-party declarations covered', () => {
    const directory = languageFixture();
    stage(directory, 'src/probe.d.ts', 'export type Probe = string;\n');
    requireFailure('check-language', directory,
      'tsconfig.json: skipLibCheck would suppress first-party declaration checks for src/probe.d.ts');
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

void it('F-11 serializes candidate verification and skips it on receipt reuse', () => {
  const workflow = readFileSync(join(root, '.github/workflows/ci.yml'), 'utf8');
  // Feature branches run CI only through their PR: a push glob would start a second, serialized run per push.
  assert.match(workflow, /push:\n    branches: \[master, develop\]\n/);
  assert.match(workflow, /cancel-in-progress: false/);
  assert.match(workflow, /if: steps\.receipt\.outputs\.reused != 'true'/);
});

void describe('F-11 receipt lookup', () => {
  const sha = 'a'.repeat(40);
  const verification = `Verify and build V2 (${sha})`;
  const run = { id: 5, path: '.github/workflows/ci.yml', head_sha: sha, run_attempt: 2, status: 'completed', conclusion: 'success' };
  const job = { name: 'v2', run_attempt: 2, conclusion: 'success', steps: [{ name: verification, conclusion: 'success' }] };
  const olderSuccess = { ...job, run_attempt: 1 };

  const cases = [
    { name: 'failed rerun', run: { ...run, conclusion: 'failure' }, jobs: null, expected: null },
    { name: 'cancelled rerun', run: { ...run, conclusion: 'cancelled' }, jobs: null, expected: null },
    { name: 'unfinished rerun', run: { ...run, status: 'in_progress', conclusion: null }, jobs: null, expected: null },
    { name: 'different SHA', run: { ...run, head_sha: 'b'.repeat(40) }, jobs: null, expected: null },
    { name: 'different workflow', run: { ...run, path: '.github/workflows/other.yml' }, jobs: null, expected: null },
    { name: 'skipped verification', run, jobs: [{ ...job, steps: [{ name: verification, conclusion: 'skipped' }] }], expected: null },
    { name: 'failed job', run, jobs: [{ ...job, conclusion: 'failure' }], expected: null },
    { name: 'older job only', run, jobs: [olderSuccess], expected: null },
    { name: 'successful latest verification', run, jobs: [job], expected: run.id },
  ];
  for (const scenario of cases) {
    void it(scenario.name, async () => {
      const { findCiReceipt } = await import('../tools/find-ci-receipt.ts');
      const jobPaths: string[] = [];
      const request: typeof fetch = (input) => {
        const url = new URL(input instanceof Request ? input.url : input);
        const base = '/repos/org/repo/actions';
        if (url.pathname === `${base}/workflows/ci.yml/runs`) {
          assert.equal(url.searchParams.get('head_sha'), sha);
          return Promise.resolve(Response.json({ workflow_runs: [scenario.run] }));
        }
        const path = url.pathname.slice(base.length);
        jobPaths.push(path);
        if (path === `/runs/${run.id}/jobs` && url.searchParams.get('filter') === 'all') {
          return Promise.resolve(Response.json({ jobs: [olderSuccess, ...(scenario.jobs ?? [])] }));
        }
        assert.equal(path, `/runs/${run.id}/attempts/${run.run_attempt}/jobs`);
        return Promise.resolve(Response.json({ jobs: scenario.jobs }));
      };
      const receipt = await findCiReceipt('https://api.github.com', 'org/repo', 'token', sha, request);
      assert.equal(receipt, scenario.expected);
      assert.deepEqual(jobPaths, scenario.jobs ? [`/runs/${run.id}/attempts/${run.run_attempt}/jobs`] : []);
    });
  }
  for (const { name: shard, gate: step } of integrationShards) {
    void it(`reuses only the completed gate for ${shard} while other jobs run`, async () => {
      const { findCiReceipt } = await import('../tools/find-ci-receipt.ts');
      const gate = `${step} (${sha})`;
      const wrongGate = { ...job, name: shard, steps: [{ name: gate.replace(sha, 'b'.repeat(40)), conclusion: 'success' }] };
      const rightGate = { ...job, name: shard, steps: [{ name: gate, conclusion: 'success' }] };
      const siblings = integrationShards.filter(entry => entry.name !== shard)
        .map(entry => ({ ...rightGate, name: entry.name }));
      const lookup = (jobs: unknown[]) => findCiReceipt('https://api.github.com', 'org/repo', 'token', sha, input => {
        const url = new URL(input instanceof Request ? input.url : input);
        const payload = url.pathname.endsWith('/runs')
          ? { workflow_runs: [{ ...run, status: 'in_progress', conclusion: null }] }
          : { jobs };
        return Promise.resolve(Response.json(payload));
      }, shard);
      assert.equal(await lookup([wrongGate, ...siblings]), null);
      assert.equal(await lookup([{ ...rightGate, steps: [{ name: gate, conclusion: 'skipped' }] }]), null);
      assert.equal(await lookup([rightGate]), run.id);
    });
  }

  void it('rejects the retired integration-temporal shard before lookup', async () => {
    const { findCiReceipt } = await import('../tools/find-ci-receipt.ts');
    const request: typeof fetch = () => assert.fail('Retired shard must not request receipts');
    await assert.rejects(findCiReceipt('https://api.github.com', 'org/repo', 'token', sha, request, 'integration-temporal'),
      { message: 'Unknown integration shard' });
  });
});

void describe('register command', () => {
  function recordsFixture(): string {
    const directory = temporaryDirectory();
    cpSync(join(root, 'docs'), join(directory, 'docs'), { recursive: true });
    return directory;
  }

  void it('reconciles the frozen records without Git metadata or V1 objects', () => {
    const result = invoke('check-registers', recordsFixture());
    assert.ok(result.output.includes('40 tasks, 173 edges, SHA-256 912abd1ca65b6dcb0455dbc74a4c72bfb80f57ad7bba65df53bf567786a55df8'), result.output);
    assert.ok(result.output.includes('40 issues, 333 checkboxes, 1253 assertions'), result.output);
    assert.ok(result.output.includes('Epic #1 roll-up passed. 40 task checkboxes.'), result.output);
    assert.ok(result.output.includes('407 paths, 32 open issues, 638 rows'), result.output);
    assert.ok(result.output.includes('22 commits through 93e33d7e46cfb444adac8e53ec07478545569146.'), result.output);
    assert.ok(result.output.includes('G1 delta parity links passed. 14/14 deltas.'), result.output);
    assert.equal(result.status, 0);
  });

  void it('reconciles the #15 Brain search interpretation with the frozen AC records', () => {
    const result = invoke('check-registers', root);
    assert.equal(result.status, 0, result.output);
    assert.ok(result.output.includes('40 issues, 333 checkboxes, 1253 assertions'), result.output);

    const register = readJson(join(root, 'docs/ac-register.json'), registerSchema.extend({
      interpretations: z.array(z.object({ scope: z.string(), authority: z.string(), interpretation: z.string() })),
    }));
    const issue = register.issues.find(entry => entry.issue === '#15');
    assert.equal(issue?.task, 'V2-014');
    assert.ok(issue);
    const markdown = readFileSync(join(root, 'docs/ac-register.md'), 'utf8');
    const issueMarkdown = markdown.split('\n## #15 · V2-014\n')[1]?.split('\n## ')[0];
    assert.ok(issueMarkdown, 'Missing #15 in AC Markdown');

    const adr = readFileSync(join(root, 'docs/adr/0006-brain-dispatch-transport.md'), 'utf8');
    const decision = adr.split('\n## Decision\n')[1]?.split('\n## ')[0];
    assert.ok(decision, 'Missing Decision in ADR 0006');
    assert.ok(decision.includes('**Option B.**'), 'ADR 0006 Decision must adopt Option B (receiver acceptance)');
    assert.ok(decision.includes('`T_authority(A) < D`'), 'Receiver acceptance must use the clock at A');
    const heading = '### #15 Brain search interpretation';
    const interpretation = decision.split(`\n${heading}\n`)[1]?.split('\n### ')[0];
    assert.ok(interpretation, 'Missing #15 Brain search interpretation in ADR 0006 Decision');

    const scope = [
      ['Acceptance criteria / 1', ['01', '02']],
      ['P0 Multi-tenant authorization — #31 #32 #36 #37 / 1', ['02', '03']],
      ['P0 Multi-tenant authorization — #31 #32 #36 #37 / 2', ['01', '03', '05']],
    ] as const;
    const expectedIds: string[] = [];
    for (const [locator, numbers] of scope) {
      const box = issue.checkboxes.find(entry => entry.locator === locator);
      assert.ok(box, `Missing #15 checkbox ${locator} in AC JSON`);
      const section = issueMarkdown.split(`\n### ${locator}\n`)[1]?.split('\n### ')[0];
      assert.ok(section, `Missing #15 checkbox ${locator} in AC Markdown`);
      for (const number of numbers) {
        const id = `#15:${locator}.${number}`;
        const assertion = box.assertions.find(entry => entry.id === id);
        assert.ok(assertion, `Missing ${id} in AC JSON`);
        assert.ok(section.includes(`- **${number} · ${assertion.gate}** ${assertion.assertion}`),
          `Missing or divergent ${id} in AC Markdown`);
        expectedIds.push(id);
      }
    }

    const bindings = interpretation.split('\n').filter(line => line.startsWith('- ')).join('\n');
    const boundIds = [...bindings.matchAll(/`(#\d+:[^`]+)`/g)].map(match => match[1]);
    assert.deepEqual(boundIds.sort(), expectedIds.sort(), 'ADR 0006 interpretation must cover exactly seven #15 assertions');

    const entries = register.interpretations.filter(entry => entry.scope === '#15 Brain search');
    const [entry] = entries;
    assert.ok(entry && entries.length === 1, 'AC JSON must have one #15 Brain search interpretation');
    const ownerDecision = 'https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/issues/143#issuecomment-7249366310';
    const adrSection = 'adr/0006-brain-dispatch-transport.md#15-brain-search-interpretation';
    assert.equal(entry.authority, `${ownerDecision}; docs/${adrSection}`, 'AC JSON must cite the Owner decision and ADR 0006');
    assert.equal(entry.interpretation, `Option B applies only to Brain search.\n\n${bindings}`,
      'AC JSON #15 interpretation diverges from ADR 0006');

    const markdownInterpretation = issueMarkdown.split(`\n${heading}\n`)[1]?.split('\n### ')[0];
    assert.ok(markdownInterpretation, 'Missing #15 Brain search interpretation in AC Markdown');
    assert.equal(markdownInterpretation.trim(),
      `${entry.interpretation}\n\nAuthority: [Owner decision](${ownerDecision}) and [ADR 0006](${adrSection}).`,
      'AC Markdown #15 interpretation diverges from AC JSON');
  });

  const dagPath = 'docs/inputs/approved-dag.txt';
  const dagMutations = [
    ['the previous 168-edge DAG', (dag: string) => dag
      .replace('021 022 023 034\n', '021 022 023\n')
      .replace('032      019 029', '032      019')
      .replace('039      023 029 030 032 033 034 035', '039      023 029 030 035'),
    'Approved DAG must have 173 edges (found 168)'],
    ['a wrong edge with the correct count', (dag: string) => dag.replace('039      023 029', '039      019 029'),
      'Approved DAG SHA-256 mismatch'],
    ['a cycle with the correct edge count', (dag: string) => dag.replace('002      001\n', '002      028\n'),
      'Approved DAG contains a cycle'],
    ['one missing edge', (dag: string) => dag.replace('032      019 029', '032      019'),
      'Approved DAG must have 173 edges (found 172)'],
  ] as const;

  for (const [name, mutate, expected] of dagMutations) {
    void it(`rejects ${name}`, () => {
      const directory = recordsFixture();
      const original = readFileSync(join(directory, dagPath), 'utf8');
      const changed = mutate(original);
      assert.notEqual(changed, original);
      write(directory, dagPath, changed);
      requireFailure('check-registers', directory, expected);
    });
  }

  const snapshotMutations = [
    ['a missing Depends on line', /^\*\*Depends on:\*\* .*\n/m, '', '#25: missing Depends on line'],
    ['a missing issue dependency', ', V2-034 (#35)', '', '#25 snapshot DAG: missing [V2-034], extra []'],
    ['an incorrect issue dependency with the correct count', 'V2-034 (#35)', 'V2-033 (#34)',
      '#25 snapshot DAG: missing [V2-034], extra [V2-033]'],
  ] as const;

  for (const [name, target, replacement, expected] of snapshotMutations) {
    void it(`rejects ${name} even with a refreshed snapshot hash`, () => {
      const directory = recordsFixture();
      const snapshotPath = 'docs/inputs/issues/25.json';
      const registerPath = 'docs/ac-register.json';
      const snapshot = JSON.parse(readFileSync(join(directory, snapshotPath), 'utf8')) as { body: string };
      const body = snapshot.body.replace(target, replacement);
      assert.notEqual(body, snapshot.body);
      const changed = `${JSON.stringify({ ...snapshot, body })}\n`;
      write(directory, snapshotPath, changed);

      const register = readJson(join(directory, registerPath), registerSchema);
      const issue = register.issues.find((entry) => entry.issue === '#25');
      assert.ok(issue);
      issue.source_sha256 = createHash('sha256').update(changed).digest('hex');
      write(directory, registerPath, `${JSON.stringify(register, null, 2)}\n`);
      requireFailure('check-registers', directory, expected);
    });
  }

  void it('rejects a missing A3 core prerequisite in an atomic assertion', () => {
    const directory = recordsFixture();
    const path = 'docs/ac-register.json';
    const register = readJson(join(directory, path), registerSchema);
    const assertion = register.issues.find((entry) => entry.issue === '#40')?.checkboxes[0]?.assertions[0];
    assert.ok(assertion);
    assert.ok(assertion.prerequisites.includes('V2-034.core'));
    assertion.prerequisites = assertion.prerequisites.filter((ref) => ref !== 'V2-034.core');
    write(directory, path, `${JSON.stringify(register, null, 2)}\n`);
    requireFailure('check-registers', directory, `${assertion.id} core predecessors: missing [V2-034]`);
  });

  // A dropped or substituted prerequisite must fail even when the structural prerequisite rules still pass.
  for (const [name, id, dropped, substitute] of [
    ['a dropped core evidence receipt', '#2:Acceptance criteria / 1.01', 'receipt:ADR-DISPOSITIONS-PM-ARCHITECT-SECURITY-OWNER', undefined],
    ['a dropped Mac record receipt', '#2:P0 Multi-product architecture expansion — #31–#41 / 3.05', 'receipt:V2-027.M', undefined],
    ['a substituted Mac record receipt', '#2:P0 Multi-product architecture expansion — #31–#41 / 3.05', 'receipt:V2-027.M', 'receipt:V2-040.M'],
  ] as const) {
    void it(`rejects ${name} in the AC baseline`, () => {
      const directory = recordsFixture();
      const path = 'docs/ac-register.json';
      const register = readJson(join(directory, path), registerSchema);
      const assertion = register.issues.flatMap((issue) => issue.checkboxes).flatMap((box) => box.assertions)
        .find((row) => row.id === id);
      assert.ok(assertion);
      assert.ok(assertion.prerequisites.includes(dropped));
      assertion.prerequisites = assertion.prerequisites.flatMap((ref) => ref !== dropped ? [ref] : substitute ? [substitute] : []);
      write(directory, path, `${JSON.stringify(register, null, 2)}\n`);
      requireFailure('check-registers', directory, `${id}: prerequisites disagrees with the baseline`);
    });
  }

  void it('accepts reordered prerequisites in the AC baseline', () => {
    const directory = recordsFixture();
    const path = 'docs/ac-register.json';
    const register = readJson(join(directory, path), registerSchema);
    const assertion = register.issues.flatMap((issue) => issue.checkboxes).flatMap((box) => box.assertions)
      .find((row) => row.id === '#2:P0 Multi-product architecture expansion — #31–#41 / 3.05');
    assert.ok(assertion && assertion.prerequisites.length > 1);
    assertion.prerequisites.reverse();
    write(directory, path, `${JSON.stringify(register, null, 2)}\n`);
    const result = invoke('check-registers', directory);
    assert.equal(result.status, 0, result.output);
  });

  const overlayId = '#31:Definition of Done / 1.01';
  const renamedOverlayId = '#31:Definition of Done / 1.99';
  for (const [name, mutation, expected] of [
    ['a renamed A3 atomic ID with unchanged counts', { id: renamedOverlayId },
      `A3 atomic assertion IDs: missing [${overlayId}], extra [${renamedOverlayId}]`],
    ['fake closing evidence', { closing_evidence: 'receipt:FAKE' },
      `${overlayId}: closing_evidence disagrees with the baseline`],
  ] as const) {
    void it(`rejects ${name}`, () => {
      const directory = recordsFixture();
      const path = 'docs/ac-register.json';
      const register = readJson(join(directory, path), registerSchema);
      const assertion = register.issues.find((entry) => entry.issue === '#31')?.checkboxes
        .flatMap((box) => box.assertions).find((row) => row.id === overlayId);
      assert.ok(assertion);
      Object.assign(assertion, mutation);
      write(directory, path, `${JSON.stringify(register, null, 2)}\n`);
      requireFailure('check-registers', directory, expected);
    });
  }

  for (const [field, replacement] of [
    ['accountable_task', 'V2-033'],
    ['assertion', 'GoGo sources/docs preserve source metadata'],
    ['environment', 'Production'],
    ['gate', 'M'],
  ] as const) {
    void it(`rejects F-01 drift in ${field} on a #33 assertion`, () => {
      const directory = recordsFixture();
      const path = 'docs/ac-register.json';
      const register = readJson(join(directory, path), registerSchema);
      const assertion = register.issues.find((entry) => entry.issue === '#33')?.checkboxes[0]?.assertions[0];
      assert.ok(assertion);
      assert.notEqual(assertion[field], replacement);
      Object.assign(assertion, { [field]: replacement });
      write(directory, path, `${JSON.stringify(register, null, 2)}\n`);
      requireFailure('check-registers', directory, `${assertion.id}: ${field} disagrees with the baseline`);
    });
  }

  void it('requires explicit regeneration with a nonblank AC baseline change record', () => {
    const directory = temporaryDirectory();
    const usage = 'Usage: node --import tsx tools/generate-ac-baseline.ts';
    const record = 'change-record.md';
    write(directory, record, ' \n');
    requireFailure('generate-ac-baseline', directory, usage, '--change-record', record, 'HEAD');
    requireFailure('generate-ac-baseline', directory, usage, '--regenerate', 'HEAD');
    requireFailure('generate-ac-baseline', directory, 'AC baseline change record must be nonblank',
      '--regenerate', '--change-record', record, 'HEAD');
  });

  function refreshFixture() {
    const directory = recordsFixture();
    const docs = join(directory, 'docs');
    const handoff = join(directory, 'handoff');
    cpSync(join(docs, 'inputs/issues'), join(handoff, 'issues-v2repo'), { recursive: true });
    for (const number of [25, 33, 40]) {
      const { body } = JSON.parse(readFileSync(join(docs, `inputs/issues/${number}.json`), 'utf8')) as { body: string };
      write(handoff, `issue-sync-a3/${number}.after.md`, body);
    }
    return { directory, docs, handoff };
  }

  for (const [number, expected] of [
    [2, '#2: snapshot bytes disagree with the handoff mirror'],
    [25, '#25: snapshot body disagrees with the A3 handoff .after.md'],
    [1, '#1: snapshot disagrees with the approved A3 Epic summary'],
  ] as const) {
    void it(`refuses to rehash unauthorized changes to #${number}`, () => {
      const { directory, docs, handoff } = refreshFixture();
      const path = `inputs/issues/${number}.json`;
      const snapshot = JSON.parse(readFileSync(join(docs, path), 'utf8')) as { body: string };
      snapshot.body += '\nUnauthorized change outside any checkbox.\n';
      write(docs, path, `${JSON.stringify(snapshot)}\n`);
      const registerPaths = ['ac-register.json', 'ac-register.md'];
      const originals = registerPaths.map((file) => readFileSync(join(docs, file)));
      requireFailure('refresh-ac', directory, expected, docs, handoff);
      assert.deepEqual(registerPaths.map((file) => readFileSync(join(docs, file))), originals);
    });
  }

  void it('refreshes approved inputs idempotently after the mirror is synced', () => {
    const { directory, docs, handoff } = refreshFixture();
    const registerPaths = ['ac-register.json', 'ac-register.md'];
    const originals = registerPaths.map((file) => readFileSync(join(docs, file)));
    const result = invoke('refresh-ac', directory, docs, handoff);
    assert.equal(result.status, 0, result.output);
    assert.deepEqual(registerPaths.map((file) => readFileSync(join(docs, file))), originals);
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
    const docs = join(directory, 'docs');
    const { watermark } = readDeltaRegister(docs);
    const history = readV1History(docs, watermark);
    const first = history.commits[0];
    assert.ok(first);
    first.parents[0] = 'a'.repeat(40);
    write(docs, historyPath, JSON.stringify(history));
    requireFailure('check-registers', directory, 'Incomplete first-parent V1 history');
  });

  function v1CloneFixture(docs: string) {
    const register = readDeltaRegister(docs);
    const history = readV1History(docs, register.watermark);
    const clone = temporaryDirectory();
    git(clone, 'init', '--quiet', '--template=');
    const storeObject = (type: string, bytes: Buffer) =>
      execFileSync('git', ['hash-object', '-w', '-t', type, '--literally', '--stdin'], {
        cwd: clone, encoding: 'utf8', env: offlineGitEnv, input: bytes,
      }).trim();
    assert.equal(storeObject('commit', Buffer.from(fixture('v1-plan-base-base64'), 'base64')), history.plan_base);
    write(clone, '.git/shallow', `${history.plan_base}\n`);
    for (const commit of history.commits) {
      assert.equal(storeObject('commit', Buffer.from(commit.object_base64, 'base64')), commit.sha);
    }
    const tree = storeObject('tree', Buffer.alloc(0));
    const identity = 'Fixture <fixture@example.invalid> 1795090000 +0000';
    const addCommit = (parents: string[], subject: string) => storeObject('commit', Buffer.from([
      `tree ${tree}`, ...parents.map((parent) => `parent ${parent}`),
      `author ${identity}`, `committer ${identity}`, '', subject, '',
    ].join('\n')));
    const middle = addCommit([register.watermark], 'Fixture intermediate');
    const side = addCommit([register.watermark], 'Fixture side branch (#222)');
    const tip = addCommit([middle, side], 'Merge pull request #221 from fixture/side');
    git(clone, 'remote', 'add', 'origin', `https://github.com/${v1Repository}.git`);
    git(clone, 'update-ref', 'refs/remotes/origin/master', tip);
    return { clone, middle, side, tip, addCommit };
  }

  for (const tool of ['snapshot-v1-deltas', 'advise-v1-deltas']) {
    void it(`F-14 ${tool} refuses a wrong origin`, () => {
      const directory = recordsFixture();
      const docs = join(directory, 'docs');
      const { clone } = v1CloneFixture(docs);
      const { watermark } = readDeltaRegister(docs);
      git(clone, 'update-ref', 'refs/remotes/origin/master', watermark);
      git(clone, 'remote', 'set-url', 'origin', `https://example.invalid/${v1Repository}.git`);
      const original = readFileSync(join(docs, historyPath));
      requireFailure(tool, directory, `V1 origin must resolve to github.com/${v1Repository}`,
        clone, ...(tool === 'snapshot-v1-deltas' ? [watermark] : []));
      assert.deepEqual(readFileSync(join(docs, historyPath)), original);
    });

    void it(`F-14 ${tool} refuses a watermark reachable only by a second parent`, () => {
      const directory = recordsFixture();
      const docs = join(directory, 'docs');
      const register = readDeltaRegister(docs);
      const { baseline } = readV1History(docs, register.watermark);
      const { clone, addCommit } = v1CloneFixture(docs);
      const merge = addCommit([baseline, register.watermark], 'Merge side branch');
      git(clone, 'update-ref', 'refs/remotes/origin/master', merge);
      const original = readFileSync(join(docs, historyPath));
      requireFailure(tool, directory, `V1 watermark ${register.watermark} is outside the first-parent chain`,
        clone, ...(tool === 'snapshot-v1-deltas' ? [register.watermark] : []));
      assert.deepEqual(readFileSync(join(docs, historyPath)), original);
    });
  }

  void it('F-14 refuses a baseline outside the local origin/master first-parent chain', () => {
    const directory = recordsFixture();
    const docs = join(directory, 'docs');
    const register = readDeltaRegister(docs);
    const { baseline, plan_base } = readV1History(docs, register.watermark);
    const { clone, addCommit } = v1CloneFixture(docs);
    const merge = addCommit([plan_base, register.watermark], 'Merge V1 history');
    git(clone, 'update-ref', 'refs/remotes/origin/master', merge);
    requireFailure('snapshot-v1-deltas', directory, `V1 baseline ${baseline} is outside the first-parent chain`, clone, merge);
  });

  void it('F-14 accepts HTTPS and SSH origins with an earlier first-parent watermark', () => {
    const directory = recordsFixture();
    const docs = join(directory, 'docs');
    const { watermark } = readDeltaRegister(docs);
    const { clone, middle, side, tip } = v1CloneFixture(docs);
    for (const origin of [`https://github.com/${v1Repository}`, `git@github.com:${v1Repository}.git`, `ssh://git@github.com/${v1Repository}.git`]) {
      git(clone, 'remote', 'set-url', 'origin', origin);
      const snapshot = invoke('snapshot-v1-deltas', directory, clone, watermark);
      assert.equal(snapshot.status, 0, snapshot.output);
      const advisory = invoke('advise-v1-deltas', directory, clone);
      assert.equal(advisory.status, 0, advisory.output);
      assert.ok(advisory.output.includes(middle) && advisory.output.includes(tip));
      assert.ok(!advisory.output.includes(side));
    }
  });

  void it('F-13 rejects an omitted V1 commit even after the register, parent and range digest are rewritten', () => {
    const directory = recordsFixture();
    const docs = join(directory, 'docs');
    const register = readDeltaRegister(docs);
    const { clone, middle, side, tip } = v1CloneFixture(docs);
    const snapshot = invoke('snapshot-v1-deltas', directory, clone, tip);
    assert.equal(snapshot.status, 0, snapshot.output);
    const refreshed = readV1History(docs, tip);
    const last = refreshed.commits.at(-1);
    assert.ok(last);
    assert.deepEqual(last.parents, [middle, side]);
    const updatedRegister = register.markdown.replace(`v1_watermark: ${register.watermark}`, `v1_watermark: ${tip}`);
    const row = (number: number, commit: string) =>
      `| ${v1Repository}#${number} · \`${commit}\` | Fixture | must port | #22 | \`plan-v2.md\` |\n`;
    const rows = `\n${row(220, middle)}${row(221, tip)}`;
    write(docs, 'v1-delta-register.md', updatedRegister + rows);
    const offline = invoke('check-registers', directory);
    assert.equal(offline.status, 0, offline.output);
    const advisory = invoke('advise-v1-deltas', directory, clone);
    assert.equal(advisory.status, 0, advisory.output);
    assert.match(advisory.output, /No V1 commits beyond the watermark/);

    refreshed.range_sha256 = '0'.repeat(64);
    write(docs, historyPath, JSON.stringify(refreshed));
    requireFailure('check-registers', directory, 'V1 first-parent range digest disagrees');

    refreshed.commits = refreshed.commits.filter((commit) => commit.sha !== middle);
    last.parents[0] = register.watermark;
    const baselineIndex = refreshed.commits.findIndex((commit) => commit.sha === refreshed.baseline);
    refreshed.range_sha256 = createHash('sha256').update(refreshed.commits.slice(baselineIndex + 1)
      .map((commit) => `${commit.sha} ${commit.parents.join(' ')} ${commit.tree}\n`).join('')).digest('hex');
    write(docs, historyPath, JSON.stringify(refreshed));
    write(docs, 'v1-delta-register.md', updatedRegister + rows.replace(row(220, middle), ''));
    requireFailure('check-registers', directory, `V1 Git commit object metadata disagrees at ${tip}`);
    requireFailure('advise-v1-deltas', directory, `(Git ${middle}, snapshot ${tip})`, clone);

    const forged = Buffer.from(last.object_base64, 'base64').toString('utf8')
      .replace(`parent ${middle}`, `parent ${register.watermark}`);
    last.object_base64 = Buffer.from(forged).toString('base64');
    write(docs, historyPath, JSON.stringify(refreshed));
    requireFailure('check-registers', directory, `V1 Git commit object SHA disagrees at ${tip}`);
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

  for (const [mutation, link, error] of [
    ['missing parity link', '', 'missing V1 parity link'],
    ['unknown parity ID', '`V1/src/goal-review.js/99`', 'unknown V1 parity ID V1/src/goal-review.js/99'],
    ['parity link to the wrong vector', '`V1/src/goal-review-push.js/01`', 'V1 parity link must match the delta vector and owner'],
  ] as const) {
    void it(`rejects a ${mutation} for the CI-fix delta`, () => {
      const directory = recordsFixture();
      const path = 'docs/v1-delta-register.md';
      const original = readFileSync(join(directory, path), 'utf8');
      const changed = original.replace(/^(\| .*#245 · `93e33d7`.* \| )`V1\/src\/goal-review\.js\/01`(?= \|)/m, `$1${link}`);
      assert.notEqual(changed, original);
      write(directory, path, changed);
      requireFailure('check-registers', directory, `93e33d7: ${error}`);
    });
  }

  const caller = 'caller: `src/ci-fix.ts#checkHead`';
  const receipt = 'receipt: `https://github.com/example/v2/actions/runs/123`';
  const revision = 'revision: `0123456789abcdef0123456789abcdef01234567`';
  const checkCiFixStatus = (status: string): string => {
    const directory = recordsFixture();
    const path = 'docs/v1-delta-register.md';
    const original = readFileSync(join(directory, path), 'utf8');
    const changed = original.replace(/^(\| .*#245 · `93e33d7`.* \| )OPEN — [^|]+ \|$/m, `$1${status} |`);
    assert.notEqual(changed, original);
    write(directory, path, changed);
    return directory;
  };

  for (const [missing, status] of [
    ['caller and receipt', 'PASS'],
    ['caller', `PASS — ${receipt}, ${revision}`],
    ['receipt', `PASS — ${caller}, ${revision}`],
    ['full revision', `PASS — ${caller}, ${receipt}, revision: \`0123456\``],
  ] as const) {
    void it(`rejects a PASS without ${missing} for the CI-fix delta`, () => {
      requireFailure('check-registers', checkCiFixStatus(status),
        '93e33d7: PASS requires a V2 caller, receipt and full V2 revision SHA');
    });
  }

  for (const [label, status] of [
    ['OPEN', 'OPEN — V2 caller pending under #20.'],
    ['BLOCKED', 'BLOCKED — receipt pending under #20.'],
    ['PASS', `PASS — ${caller}, ${receipt}, ${revision}`],
  ] as const) {
    void it(`accepts a valid ${label} status for the CI-fix delta`, () => {
      const { status: result, output } = invoke('check-registers', checkCiFixStatus(status));
      assert.equal(result, 0, output);
      assert.match(output, /G1 delta parity links passed\. 14\/14 deltas\./);
    });
  }
});

void describe('admission guest read-only checkout', () => {
  // In the admission guest the checkout is root-owned and not writable by the test user (guest.sh); only dist/ and
  // the OS temporary directory are. A test that makes its scratch directory inside the source tree passes on a
  // hosted runner and fails there with EACCES (GOGO-82 self-acceptance, run 45222692660: v2, integration-postgres).
  // Scope: only the direct call form below in tracked .ts files under test/, tools/, src/. An alias of mkdtemp or a
  // source-tree path held in an intermediate variable is not detected.
  void it('no tracked .ts file calls mkdtemp[Sync](join|resolve(import.meta.dirname | process.cwd(), ...)) directly', () => {
    const inTree = /mkdtemp(?:Sync)?\(\s*(?:join|resolve)\(\s*(?:import\.meta\.dirname|process\.cwd\(\))/;
    const offenders = git(root, 'ls-files', '-z', '--', 'test', 'tools', 'src').split('\0')
      .filter(path => path.endsWith('.ts') && inTree.test(readFileSync(join(root, path), 'utf8')));
    assert.deepEqual(offenders, []);
  });
});
