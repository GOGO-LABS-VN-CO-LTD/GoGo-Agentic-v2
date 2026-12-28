import { ESLint } from 'eslint';
import config from '../eslint.config.ts';
import { lintChunks, lintTargets, runLintChunks } from './lint-chunks.ts';

const paths = process.argv.slice(2);
if (paths.length === 0) {
  // #576: the whole set, in fresh child processes over deterministic chunks (tools/lint-chunks.ts). Each child is this
  // script with explicit paths, so it lints exactly as a single-process run does.
  const chunks = lintChunks(await lintTargets(config));
  process.exitCode = await runLintChunks(chunks, files => [process.execPath, [...process.execArgv, import.meta.filename, ...files]]);
} else {
  const eslint = new ESLint({ overrideConfigFile: true, overrideConfig: config });
  const results = await eslint.lintFiles(paths);
  const formatter = await eslint.loadFormatter('stylish');
  const output = await formatter.format(results);
  if (output) console.error(output);
  if (results.some((result) => result.errorCount > 0 || result.warningCount > 0)) {
    process.exitCode = 1;
  }
}
