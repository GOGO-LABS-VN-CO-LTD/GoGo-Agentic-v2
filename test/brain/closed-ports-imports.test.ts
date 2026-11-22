import assert from 'node:assert/strict';
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { test } from 'node:test';
import ts from 'typescript';
import {
  brainAdapterPath,
  brainBoundaryViolations,
  brainModuleReferences,
} from '../../tools/check-brain-boundary.ts';
import { typescriptPath } from '../../tools/inputs.ts';

// G4 R3.9 (e)(2). While src/brain/closed-ports.ts exists, only the pilot entry (R3.9 (f), not on develop yet) may
// import it, and only the Cognee adapter itself imports adapter modules — the same rule as
// tools/check-brain-boundary.ts `moduleAllowed`, which this test does not relax. The G8 PR that relaxes the adapter rule
// deletes closed-ports.ts and this test with it.
const CLOSED_PORTS = 'src/brain/closed-ports.ts';
const ENTRY = 'src/entry/reasoning-worker.ts';
const ADAPTERS = 'src/brain/adapters/';
const root = join(import.meta.dirname, '../..');

type Edge = { from: string; to: string; line: number };

// Every module reference comes from the boundary checker's AST and symbol resolution, never from text (a comment may
// name the module): import, `import type`, `export … from`, `import x = require(…)`, `import(…)` and loader aliases.
// A specifier that cannot be resolved statically is reported: the pin cannot prove where it points.
function moduleEdges(files: ReadonlyMap<string, string>): { edges: Edge[]; unresolved: string[] } {
  const edges: Edge[] = [];
  const unresolved: string[] = [];
  for (const { from, line, modules } of brainModuleReferences(files)) {
    if (!modules?.length) {
      unresolved.push(`${from}:${line}`);
      continue;
    }
    for (const { target } of modules) if (target) edges.push({ from, to: target, line });
  }
  return { edges, unresolved };
}

function pinViolations(files: ReadonlyMap<string, string>): string[] {
  const { edges, unresolved } = moduleEdges(files);
  const failures = unresolved.map(at => `${at}: module specifier cannot be resolved statically`);
  for (const { from, to, line } of edges) {
    if (to === CLOSED_PORTS && from !== ENTRY) failures.push(`${from}:${line}: imports ${CLOSED_PORTS}`);
    if (to.startsWith(ADAPTERS) && from !== brainAdapterPath) failures.push(`${from}:${line}: imports adapter ${to}`);
  }
  return failures;
}

async function sources(directory: string): Promise<string[]> {
  const entries = await readdir(directory, { withFileTypes: true });
  const nested = await Promise.all(entries.map(entry => entry.isDirectory()
    ? sources(join(directory, entry.name)) : Promise.resolve(typescriptPath.test(entry.name) ? [join(directory, entry.name)] : [])));
  return nested.flat();
}

async function srcFiles() {
  const paths = await sources(join(root, 'src'));
  return new Map(await Promise.all(paths.map(async file =>
    [relative(root, file).split('\\').join('/'), await readFile(file, 'utf8')] as const)));
}

void test('only the pilot entry may import the closed ports, and only Cognee may import adapter modules', async () => {
  const files = await srcFiles();
  assert.ok(files.has(CLOSED_PORTS));
  assert.deepEqual(pinViolations(files), []);
  const importers = moduleEdges(files).edges.filter(edge => edge.to === CLOSED_PORTS).map(edge => edge.from);
  // Today the entry does not exist, so nothing imports the closed ports.
  if (!files.has(ENTRY)) assert.deepEqual(importers, []);
  else assert.deepEqual([...new Set(importers)], [ENTRY]);
});

void test('the closed ports module itself imports types only', async () => {
  const code = await readFile(join(root, CLOSED_PORTS), 'utf8');
  const source = ts.createSourceFile(CLOSED_PORTS, code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const imports = source.statements.filter(ts.isImportDeclaration);
  assert.ok(imports.length > 0);
  for (const node of imports) assert.ok(node.importClause?.isTypeOnly, node.getText(source));
  assert.equal(source.statements.filter(ts.isExportDeclaration).filter(node => node.moduleSpecifier).length, 0);
});

void test('the pin rejects every reviewed static-import blind spot', () => {
  const base = new Map([[CLOSED_PORTS, 'export const c = 1;\n'], [`${ADAPTERS}cognee.ts`, 'export const a = 1;\n']]);
  const fixtures: [string, string, string][] = [
    ['C1P-F-01', 'src/reasoning/js-specifier.ts', "void import('../brain/closed-ports.js');\n"],
    ['C1P-F-03', 'src/reasoning/shadowed.ts',
      "const target = './safe.ts'; function load() { const target = '../brain/closed-ports.ts'; return import(target); } void load;\n"],
    ['C1P-F-04 alias', 'src/reasoning/alias.ts', "const load = require; void load('../brain/closed-ports.ts');\n"],
    ['C1P-F-04 module.require', 'src/reasoning/module-require.ts', "void module.require('../brain/closed-ports.ts');\n"],
    ['C1P-F-05', `${ADAPTERS}helper.ts`, "import { a } from './cognee.ts';\n"],
  ];
  const accepted = fixtures
    .filter(([, path, code]) => pinViolations(new Map([...base, [path, code]])).length === 0)
    .map(([id]) => id);
  assert.deepEqual(accepted, []);
});

void test('C1P-F-06 checks the original relative path and the NodeNext target', () => {
  const helper = 'src/brain/helper.ts';
  const index = `${ADAPTERS}index.ts`;
  const importer = 'src/reasoning/root.ts';
  const files = new Map([[helper, 'export {};'], [index, 'export {};']]);
  for (const [from, specifier, target] of [
    [importer, '../../../src/brain/helper.js', helper],
    [brainAdapterPath, '../../../../src/brain/helper.ts', helper],
    [importer, '../brain/adapters', index],
  ] as const) {
    const fixture = new Map([...files, [from, `import '${specifier}';`]]);
    assert.deepEqual(brainModuleReferences(fixture)[0]?.modules, [{ specifier, target }]);
    assert.deepEqual(brainBoundaryViolations(fixture), [
      `${from}:1: provider SDK, MCP or unapproved module boundary`,
    ], `${from} imports ${specifier}`);
  }
  assert.deepEqual(brainBoundaryViolations(new Map([...files, [importer, "import '../brain/helper.js';"]])), []);
});

void test('C1P-F-07 follows ambient CommonJS require in a .cts file and respects local shadowing', () => {
  const from = 'src/reasoning/load.cts';
  const target = '../brain/closed-ports.js';
  const files = new Map([[CLOSED_PORTS, 'export {};'], [from, [
    'declare function require(id: string): unknown;',
    `require('${target}');`,
    'const load = require;',
    `load('${target}');`,
    `function local(require: (id: string) => void) { require('${target}'); }`,
  ].join('\n')]]);
  assert.deepEqual(pinViolations(files), [2, 4].map(line => `${from}:${line}: imports ${CLOSED_PORTS}`));
  files.set(from, `declare const require: (id: string) => unknown; require('${target}');`);
  assert.deepEqual(pinViolations(files), [`${from}:1: imports ${CLOSED_PORTS}`]);
});

void test('C1P-F-08 reports an unresolved import when a for-of array can change', () => {
  const from = 'src/reasoning/loop.ts';
  for (const mutation of [
    "targets.push('../brain/closed-ports.ts');",
    "const alias = targets; alias[0] = '../brain/closed-ports.ts';",
  ]) {
    const files = new Map([[from, [
      "const targets = ['./safe.ts'];",
      mutation,
      'for (const target of targets) { const name = target; void import(name); }',
    ].join('\n')]]);
    assert.deepEqual(pinViolations(files), [`${from}:3: module specifier cannot be resolved statically`], mutation);
    assert.deepEqual(brainBoundaryViolations(files), [`${from}:3: provider SDK, MCP or unapproved module boundary`]);
  }
});

void test('the pin fails on each forbidden reference and agrees with check-brain-boundary on adapter imports', () => {
  const base = new Map([[CLOSED_PORTS, 'export const c = 1;\n'], [`${ADAPTERS}cognee.ts`, 'export const a = 1;\n']]);
  const forbidden: [string, string, string][] = [
    ['src/reasoning/root.ts', "import { providerNotBound } from '../brain/closed-ports.ts';\n", CLOSED_PORTS],
    ['src/reasoning/root.ts', "import type { ClosedPorts } from '../brain/closed-ports.ts';\n", CLOSED_PORTS],
    ['src/brain/index.ts', "export * from './closed-ports.ts';\n", CLOSED_PORTS],
    ['src/reasoning/lazy.ts', "export const load = () => import('../brain/closed-ports.ts');\n", CLOSED_PORTS],
    ['src/entry/other.ts', "import { providerNotBound } from '../brain/closed-ports.ts';\n", CLOSED_PORTS],
    ['src/reasoning/root.ts', "import { a } from '../brain/adapters/cognee.ts';\n", 'adapter'],
    ['src/brain/gateway.ts', "export { a } from './adapters/cognee.ts';\n", 'adapter'],
    ['src/brain/types.ts', "export type A = typeof import('./adapters/cognee.ts');\n", 'adapter'],
  ];
  for (const [path, code, kind] of forbidden) {
    const failures = pinViolations(new Map([...base, [path, code]]));
    assert.equal(failures.length, 1, `${path}: ${code}`);
    assert.match(failures[0] ?? '', kind === 'adapter' ? /imports adapter/ : /imports src\/brain\/closed-ports\.ts/);
  }
  // A const specifier is followed by its symbol; a dynamic one is reported rather than skipped.
  assert.match(pinViolations(new Map([...base, ['src/reasoning/x.ts', "const m = '../brain/closed-ports.ts'; void import(m);\n"]]))[0] ?? '',
    /imports src\/brain\/closed-ports\.ts/);
  assert.match(pinViolations(new Map([...base, ['src/reasoning/x.ts', 'declare function target(): string; void import(target());\n']]))[0] ?? '',
    /cannot be resolved statically/);
  // The entry may import the closed ports; only the adapter itself may import from the adapters directory.
  assert.deepEqual(pinViolations(new Map([...base, [ENTRY, "import { providerNotBound } from '../brain/closed-ports.ts';\n"]])), []);
  assert.match(pinViolations(new Map([...base, [`${ADAPTERS}helper.ts`, "import { a } from './cognee.ts';\n"]]))[0] ?? '',
    /imports adapter/);
  // The repository boundary check refuses the same value import of an adapter: the pin is not looser than it.
  const adapterImport = new Map([...base, ['src/reasoning/root.ts', "import { a } from '../brain/adapters/cognee.ts';\nvoid a;\n"]]);
  assert.ok(brainBoundaryViolations(adapterImport).some(message => message.startsWith('src/reasoning/root.ts:1:')));
});

void test('source collection includes every TypeScript extension checked by the Brain boundary', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'closed-ports-pin-'));
  try {
    const names = ['fixture.ts', 'fixture.tsx', 'fixture.mts', 'fixture.cts', 'ignored.js'];
    await Promise.all(names.map(name => writeFile(join(directory, name), '')));
    assert.deepEqual((await sources(directory)).map(path => path.slice(directory.length + 1)).sort(),
      ['fixture.cts', 'fixture.mts', 'fixture.ts', 'fixture.tsx']);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
