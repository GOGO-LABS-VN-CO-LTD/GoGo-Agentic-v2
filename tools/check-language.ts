import { spawnSync } from 'node:child_process';
import { lstatSync, readFileSync } from 'node:fs';
import { basename, extname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import ts from 'typescript';
import {
  distPath, git, gitEntries, javascriptPath, offlineGitEnv, repoRoot, runCheck, typescriptPath,
} from './inputs.ts';

function checkConfigs(root: string, paths: string[], sources: string[]): string[] {
  const failures: string[] = [];
  const compiled = new Set<string>();
  const workspaceConfig = 'tsconfig.json';
  for (const path of paths) {
    const config = ts.getParsedCommandLineOfConfigFile(join(root, path), {}, {
      ...ts.sys,
      onUnRecoverableConfigFileDiagnostic: (diagnostic) => {
        throw new Error(`${path}: ${ts.flattenDiagnosticMessageText(diagnostic.messageText, ' ')}`);
      },
    });
    if (!config) throw new Error(`Cannot read compiler settings in ${path}`);
    for (const diagnostic of config.errors) {
      failures.push(`${path}: ${ts.flattenDiagnosticMessageText(diagnostic.messageText, ' ')}`);
    }
    const options = config.options;
    const required = {
      strict: true,
      noImplicitAny: true,
      noEmitOnError: true,
      noUncheckedIndexedAccess: true,
      exactOptionalPropertyTypes: true,
    } as const;
    for (const key of Object.keys(required) as (keyof typeof required)[]) {
      if (options[key] !== required[key]) failures.push(`${path}: ${key} must be true`);
    }
    if (options.allowJs !== false) failures.push(`${path}: allowJs must be false`);
    if (options.noCheck) failures.push(`${path}: noCheck must be disabled`);
    if (options.skipDefaultLibCheck) failures.push(`${path}: skipDefaultLibCheck must be disabled`);
    if (options.skipLibCheck) {
      const declarations = new Set([...sources, ...config.fileNames.map(file => relative(root, file))]);
      for (const file of declarations) {
        if (/\.d\.(?:ts|mts|cts)$/i.test(file) && !file.split(sep).includes('node_modules')) {
          failures.push(`${path}: skipLibCheck would suppress first-party declaration checks for ${file}`);
        }
      }
    }
    for (const key of [
      'alwaysStrict', 'noImplicitThis', 'strictBindCallApply', 'strictBuiltinIteratorReturn',
      'strictFunctionTypes', 'strictNullChecks', 'strictPropertyInitialization', 'useUnknownInCatchVariables',
    ] as const) {
      if (options[key] === false) failures.push(`${path}: ${key} must not override strict mode`);
    }
    const output = options.outDir && relative(root, options.outDir);
    if (!options.noEmit && (!output || isAbsolute(output) || output === '..' ||
        output.startsWith(`..${sep}`) || !distPath.test(output.split(sep).join('/') + '/'))) {
      failures.push(`${path}: emit must go under a dist/ directory inside the repository`);
    }
    if (options.outFile || options.declarationDir) {
      failures.push(`${path}: emit paths must use outDir`);
    }
    if (path === workspaceConfig) {
      if (options.noEmit || options.emitDeclarationOnly || options.module !== ts.ModuleKind.NodeNext) {
        failures.push(`${path}: workspace build must emit NodeNext JavaScript`);
      }
      for (const file of config.fileNames) compiled.add(relative(root, file));
    }
  }
  for (const path of sources) {
    if (!compiled.has(path)) failures.push(`Uncompiled TypeScript: ${path}`);
  }
  return failures;
}

const jsInterpreters = new Set(['node', 'nodejs', 'bun', 'deno', 'tsx', 'js', 'qjs', 'jsc', 'd8']);

// env -S permits quoted words, including spaces inside an assignment or path.
function splitEnvString(line: string): string[] | undefined {
  const words: string[] = [];
  let word: string | undefined;
  let quote = '';
  for (let i = 0; i < line.length; i++) {
    let ch = line.charAt(i);
    if (!quote && ch === '#' && word === undefined) break;
    if ((ch === "'" || ch === '"') && (!quote || quote === ch)) {
      quote = quote ? '' : ch;
      word ??= '';
      continue;
    }
    if (!quote && (ch === ' ' || ch === '\t' || line.startsWith('\\_', i))) {
      if (ch === '\\') i++;
      if (word !== undefined) words.push(word);
      word = undefined;
      continue;
    }
    if (ch === '\\' && (quote !== "'" || ["'", '\\'].includes(line.charAt(i + 1)))) {
      ch = line.charAt(++i);
      if (ch === 'c' && !quote) break;
      const escapes: Record<string, string> = { _: ' ', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v' };
      if (!ch || (!Object.hasOwn(escapes, ch) && !'#$"\'\\ '.includes(ch))) return undefined;
      ch = escapes[ch] ?? ch;
    }
    word = (word ?? '') + ch;
  }
  if (quote) return undefined;
  if (word !== undefined) words.push(word);
  return words;
}

function envProgram(line: string): string | undefined {
  const raw = line.matchAll(/[^ \t]+/g);
  let words: string[] | undefined;
  let options = true;
  for (;;) {
    const match = words ? undefined : raw.next().value;
    const arg = words ? words.shift() : match?.[0];
    if (arg === undefined) return undefined;
    if (!options || !arg.startsWith('-')) {
      if (!arg.includes('=')) return arg;
      options = false;
      continue;
    }
    if (arg === '--') {
      options = false;
      continue;
    }
    if (/^-[iv]*$/.test(arg) || arg === '--ignore-environment' || arg === '--debug') continue;

    // The first -S consumes the rest of the interpreter line. A nested -S
    // consumes one operand from the already split argument list.
    const split = /^(?:-[iv]*S|--split-string(?:=|$))/.exec(arg);
    if (split) {
      const operand = match ? line.slice(match.index + split[0].length) : arg.slice(split[0].length) || words?.shift();
      const expanded = operand === undefined ? undefined : splitEnvString(operand);
      if (!expanded) return undefined;
      words = expanded.concat(words ?? []);
      continue;
    }
    // These options take an attached or separate operand, even in a bundle.
    const option = /^(?:-[iv]*[uCPa]|--(?:unset|chdir|argv0)(?==|$))/.exec(arg);
    if (!option) return undefined;
    if (arg === option[0]) {
      if (words) words.shift();
      else raw.next();
    }
  }
}

function isNodeScript(source: string, checkSyntax: boolean): boolean {
  if (source.startsWith('#!')) {
    const line = source.split(/[\r\n]/, 1)[0]?.slice(2).trim() ?? '';
    const interpreter = line.split(/[ \t]/, 1)[0] ?? '';
    const program = basename(interpreter) === 'env' ? envProgram(line.slice(interpreter.length)) : interpreter;
    return jsInterpreters.has(basename(program ?? ''));
  }
  if (!checkSyntax || !source.trim() || source.includes('\0')) return false;
  // Node can invoke executable or suffixless text without a shebang.
  return ['commonjs', 'module'].some(format => {
    const result = spawnSync(process.execPath, [`--input-type=${format}`, '--check'], { input: source });
    if (result.error) throw result.error;
    return result.status === 0;
  });
}

runCheck(() => {
  const flags = process.argv.slice(2);
  if (flags.length && (flags.length !== 1 || flags[0] !== '--release')) {
    throw new Error('Usage: check-language [--release]');
  }

  const root = repoRoot();
  const entries = git(root, 'ls-files', '--stage', '-z');
  const pending = git(root, 'ls-files', '--unmerged', '-z');
  const mergePath = git(root, 'rev-parse', '--git-path', 'MERGE_HEAD').trimEnd();
  const inspectWorktree = !flags.length && pending.length > 0 && lstatSync(resolve(root, mergePath), { throwIfNoEntry: false })?.isFile();
  const tracked = gitEntries(inspectWorktree
    ? entries.split('\0').filter(entry => /^\d+ [a-f0-9]{40} 0\t/.test(entry)).join('\0')
    : entries, /^(\d+ [a-f0-9]{40}) 0\t([\s\S]+)$/);
  if (inspectWorktree) {
    // Local validation can run before the integrator stages the checked resolution.
    const paths = new Set(pending.split('\0').filter(Boolean).map(entry => entry.slice(entry.indexOf('\t') + 1)));
    for (const path of paths) {
      const file = join(root, path);
      const stat = lstatSync(file, { throwIfNoEntry: false });
      if (!stat?.isFile() || /^(?:<{7} |\|{7} |={7}$|>{7} )/m.test(readFileSync(file, 'utf8'))) {
        throw new Error(`Unresolved merge in working tree: ${path}`);
      }
      tracked.set(path, stat.mode & 0o111 ? '100755' : '100644');
    }
  }
  const shebangMatches = spawnSync('git', ['grep', '--cached', '-l', '-z', '-a', '-e', '^#!'],
    { cwd: root, env: offlineGitEnv, encoding: 'utf8' });
  if (shebangMatches.error || (shebangMatches.status !== 0 && shebangMatches.status !== 1)) {
    throw new Error('Cannot inspect tracked shebangs', { cause: shebangMatches.error ?? shebangMatches.stderr });
  }
  const shebangPaths = new Set(shebangMatches.stdout.split('\0'));
  const paths = [...tracked.keys()];
  const sources = paths.filter((path) => typescriptPath.test(path));
  const stems = new Set(sources.map((path) => path.replace(typescriptPath, '')));
  const failures: string[] = [];
  for (const [path, entry] of tracked) {
    const [mode, blob = ''] = entry.split(' ');
    if (distPath.test(path) || /\.tsbuildinfo$/i.test(path) ||
        (javascriptPath.test(path) && stems.has(path.replace(javascriptPath, '')))) {
      failures.push(`Tracked emit: ${path}`);
      continue;
    }
    if (javascriptPath.test(path)) {
      failures.push(`Unauthorized tracked JavaScript: ${path}`);
      continue;
    }
    if ((mode === '100755' || mode === '100644') && !typescriptPath.test(path)) {
      const checkSyntax = mode === '100755' || !extname(path);
      const file = join(root, path);
      const stat = lstatSync(file, { throwIfNoEntry: false });
      if ((blob && (checkSyntax || shebangPaths.has(path)) && isNodeScript(git(root, 'cat-file', 'blob', blob), checkSyntax)) ||
          (stat?.isFile() && isNodeScript(readFileSync(file, 'utf8'), checkSyntax || Boolean(stat.mode & 0o111)))) {
        failures.push(`Unauthorized tracked JavaScript: ${path}`);
      }
    }
  }
  const configs = new Set(['tsconfig.json', ...paths.filter((path) => /^tsconfig.*\.json$/i.test(basename(path)))]);
  failures.push(...checkConfigs(root, [...configs], sources));
  if (failures.length) throw new Error(failures.join('\n'));
  console.log('Language lock passed. Tracked handwritten JavaScript and suffixless Node scripts: 0.');
});
