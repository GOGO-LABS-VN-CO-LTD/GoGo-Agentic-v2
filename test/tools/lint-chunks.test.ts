import assert from 'node:assert/strict';
import { mkdir, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { ESLint } from 'eslint';
import tseslint from 'typescript-eslint';
import config from '../../eslint.config.ts';
import { globalIgnores, LINT_CHUNKS, LINT_PATTERN, lintChunks, lintTargets, runLintChunks } from '../../tools/lint-chunks.ts';

// #576 (PR #592): the no-argument lint runs over deterministic chunks in fresh child processes.
void test('#576 lint chunks cover the sorted selection exactly once, contiguous and balanced', () => {
  assert.equal(LINT_CHUNKS, 6);
  for (const length of [0, 1, 5, 6, 7, 12, 639]) {
    const files = Array.from({ length }, (_, index) => `f${String(index).padStart(4, '0')}.ts`);
    const chunks = lintChunks(files);
    assert.equal(chunks.length, Math.min(LINT_CHUNKS, length), String(length));
    assert.ok(chunks.every(chunk => chunk.length > 0));
    assert.deepEqual(chunks.flat(), files, 'every file once, in order, no overlap');
    const sizes = chunks.map(chunk => chunk.length);
    assert.ok(sizes.length === 0 || Math.max(...sizes) - Math.min(...sizes) <= 1, sizes.join());
    assert.deepEqual(lintChunks(files), chunks, 'deterministic');
  }
  for (const count of [0, -1, 1.5]) assert.throws(() => lintChunks(['a.ts'], count), { message: 'lint_chunk_count' });
});

// The chunked set is ESLint's own selection: the same pattern under the config's global ignores and ESLint's defaults,
// compared with what ESLint lints when it really parses each file.
void test('#576 lint targets are exactly the files ESLint selects for the pattern', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'lint-targets-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const files = ['a.ts', 'b.mts', 'c.cts', 'd.tsx', 'types.d.ts', 'e.js', 'sub/f.ts', 'dist/x.ts', 'sub/dist/y.ts',
    'node_modules/pkg/z.ts', '.hidden/h.ts'];
  for (const file of files) {
    await mkdir(dirname(join(root, file)), { recursive: true });
    await writeFile(join(root, file), 'export const value = 1;\n');
  }
  assert.ok(globalIgnores(config).some(entry => entry.ignores?.includes('**/dist/**')));
  const parsed = new ESLint({ cwd: root, overrideConfigFile: true, overrideConfig: [...globalIgnores(config),
    { files: [LINT_PATTERN], languageOptions: { parser: tseslint.parser } }] });
  const expected = (await parsed.lintFiles([LINT_PATTERN])).map(result => result.filePath).sort();
  const selected = await lintTargets(config, root);
  assert.deepEqual(selected, expected);
  for (const file of ['a.ts', 'b.mts', 'c.cts', 'd.tsx', 'types.d.ts', 'sub/f.ts']) assert.ok(selected.includes(join(root, file)), file);
  for (const file of ['e.js', 'dist/x.ts', 'sub/dist/y.ts', 'node_modules/pkg/z.ts']) assert.ok(!selected.includes(join(root, file)), file);
});

const node = (source: string) => [process.execPath, ['--input-type=module', '-e', source]] as const;

void test('#576 a chunk whose lint fails makes the run fail; later chunks still run', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'lint-chunk-fail-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const bad = join(root, 'bad.js');
  await writeFile(bad, 'const unused = 1;\n');
  const marker = join(root, 'ran');
  // A real ESLint run on its chunk, exiting the way tools/lint.ts does on a finding.
  const lint = `import { ESLint } from 'eslint';
const eslint = new ESLint({ cwd: ${JSON.stringify(root)}, overrideConfigFile: true, overrideConfig: [{ rules: { 'no-unused-vars': 'error' } }] });
const results = await eslint.lintFiles(process.argv.slice(1));
console.error(await (await eslint.loadFormatter('stylish')).format(results));
if (results.some(result => result.errorCount > 0 || result.warningCount > 0)) process.exitCode = 1;`;
  const status = await runLintChunks([[bad], [marker]], files => files[0] === marker
    ? node(`(await import('node:fs')).writeFileSync(${JSON.stringify(marker)}, 'x')`)
    : [process.execPath, ['--input-type=module', '-e', lint, ...files]]);
  assert.equal(status, 1);
  const { existsSync } = await import('node:fs');
  assert.ok(existsSync(marker), 'the next chunk ran');
  assert.equal(await runLintChunks([['a'], ['b']], () => node('process.exitCode = 0')), 0);
});

void test('#576 a chunk killed by a signal or never started is never clean', async () => {
  // An OOM abort (SIGABRT, exit 134 in the guest) and a kill: no exit code at all.
  assert.equal(await runLintChunks([['a']], () => node('process.abort()')), 1);
  assert.equal(await runLintChunks([['a'], ['b']], files => files[0] === 'b'
    ? node("process.kill(process.pid, 'SIGKILL')") : node('process.exitCode = 0')), 1);
  assert.equal(await runLintChunks([['a']], () => [join(tmpdir(), 'no-such-lint-binary'), []]), 1);
});
