import { ESLint } from 'eslint';
import config from '../eslint.config.ts';

const eslint = new ESLint({ overrideConfigFile: true, overrideConfig: config });
const paths = process.argv.slice(2);
const results = await eslint.lintFiles(paths.length ? paths : ['**/*.{ts,tsx,mts,cts}']);
const formatter = await eslint.loadFormatter('stylish');
const output = await formatter.format(results);
if (output) console.error(output);
if (results.some((result) => result.errorCount > 0 || result.warningCount > 0)) {
  process.exitCode = 1;
}
