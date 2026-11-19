import { spawnSync } from 'node:child_process';
import { lstatSync, readFileSync } from 'node:fs';
import { basename, extname, isAbsolute, join, relative, sep } from 'node:path';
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

const nodeShebang = /^#![ \t]*(?:(?:[^\s]*\/)?env[ \t]+(?:-S[ \t]+)?(?:--[ \t]+)?)?(?:[^\s]*\/)?node(?:js)?(?:\s|$)/;

function isNodeScript(source: string, checkSyntax: boolean): boolean {
  if (source.startsWith('#!')) return nodeShebang.test(source);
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
  const tracked = gitEntries(git(root, 'ls-files', '--stage', '-z'), /^(\d+ [a-f0-9]{40}) 0\t([\s\S]+)$/);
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
      if (((checkSyntax || shebangPaths.has(path)) && isNodeScript(git(root, 'cat-file', 'blob', blob), checkSyntax)) ||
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
