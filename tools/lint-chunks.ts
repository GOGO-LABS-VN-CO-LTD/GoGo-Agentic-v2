import { spawn } from 'node:child_process';
import { ESLint } from 'eslint';
import type { Linter } from 'eslint';

// #576 (PR #592): the no-argument lint runs in fresh child processes, one per chunk, so the type-aware ESLint program
// and the per-file state it accumulates never exceed the admission guest's default V8 heap in one process. Measured on
// B1 (8c2310a0, 639 files): the whole set in one process needs about 2304 MB of heap, two halves still OOM at 1536;
// four chunks pass at 1536 but two of them OOM at 1280; six chunks pass at 1280, so at the 1536 target each keeps at
// least 256 MB of headroom (peak RSS per chunk in the commit message). The type-aware program alone is most of a chunk's
// heap, so more chunks buy little and cost one program build each.
export const LINT_PATTERN = '**/*.{ts,tsx,mts,cts}';
export const LINT_CHUNKS = 6;

// ESLint's own selection for LINT_PATTERN under the config's global ignores (and ESLint's defaults, node_modules and
// .git), not a second glob: ESLint enumerates and filters the files, a parser that reads nothing answers an empty
// program per file, and no rule runs. The list is sorted so the chunks are deterministic.
const emptyParser = {
  parseForESLint: () => ({
    ast: { type: 'Program', body: [], sourceType: 'module', range: [0, 0], comments: [], tokens: [],
      loc: { start: { line: 1, column: 0 }, end: { line: 1, column: 0 } } },
  }),
} as unknown as Linter.Parser;

export const globalIgnores = (config: readonly Linter.Config[]) =>
  config.filter(entry => entry.ignores !== undefined && Object.keys(entry).every(key => key === 'ignores' || key === 'name'));

export async function lintTargets(config: readonly Linter.Config[], cwd = process.cwd()): Promise<string[]> {
  const eslint = new ESLint({ cwd, overrideConfigFile: true, overrideConfig: [...globalIgnores(config),
    { files: [LINT_PATTERN], languageOptions: { parser: emptyParser } }] });
  const results = await eslint.lintFiles([LINT_PATTERN]);
  return results.map(result => result.filePath).sort();
}

// Contiguous slices of the sorted list, sizes differing by at most one; never an empty chunk.
export function lintChunks<T>(files: readonly T[], count = LINT_CHUNKS): T[][] {
  if (!Number.isInteger(count) || count < 1) throw new Error('lint_chunk_count');
  const parts = Math.min(count, files.length);
  const chunks: T[][] = [];
  let start = 0;
  for (let index = 0; index < parts; index += 1) {
    const size = Math.floor(files.length / parts) + (index < files.length % parts ? 1 : 0);
    chunks.push(files.slice(start, start + size));
    start += size;
  }
  return chunks;
}

export type LintChild = (files: readonly string[]) => readonly [command: string, args: readonly string[]];

// The chunks one after another (the guest has two vCPUs), output inherited (stylish from each child). The run is clean
// only if every child exits 0: a lint failure, a spawn error and a signal (an OOM abort, a kill) all fail it.
export async function runLintChunks(chunks: readonly (readonly string[])[], child: LintChild): Promise<number> {
  let failed = false;
  for (const [index, files] of chunks.entries()) {
    const [command, args] = child(files);
    const outcome = await new Promise<{ code: number | null; signal: NodeJS.Signals | null; error?: Error }>(done => {
      const process = spawn(command, args, { stdio: 'inherit' });
      process.once('error', error => done({ code: null, signal: null, error }));
      process.once('exit', (code, signal) => done({ code, signal }));
    });
    if (outcome.code !== 0) {
      failed = true;
      const reason = outcome.error ? `spawn error ${outcome.error.message}` : outcome.signal ? `signal ${outcome.signal}` : `exit ${outcome.code}`;
      console.error(`lint chunk ${index + 1}/${chunks.length} (${files.length} files) failed: ${reason}`);
    }
  }
  return failed ? 1 : 0;
}
