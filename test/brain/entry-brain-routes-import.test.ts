import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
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

// #576 (Owner 2026-12-25). C1 closed ports are gone: the production reasoning worker binds the real G8 route factory.
// The only exception to "no src module outside src/brain/adapters/ imports an adapter" is exactly one static named
// import of `createCogneeBrainRoutes` from '../brain/adapters/cognee.ts' in src/entry/reasoning-worker.ts. Every other
// form (alias, namespace, default, type-only, second binding, re-export, dynamic import, require, another file) and
// every raw transport or provider literal in the entry stays forbidden by tools/check-brain-boundary.ts.
const ENTRY = 'src/entry/reasoning-worker.ts';
const ADAPTERS = 'src/brain/adapters/';
const SPECIFIER = '../brain/adapters/cognee.ts';
const APPROVED = `import { createCogneeBrainRoutes } from '${SPECIFIER}';\n`;
const root = join(import.meta.dirname, '../..');

type Edge = { from: string; to: string; line: number };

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

// Adapter edges from outside the adapter module itself, from the boundary checker's AST and symbol resolution.
function adapterImporters(files: ReadonlyMap<string, string>): string[] {
  const { edges, unresolved } = moduleEdges(files);
  return [...unresolved.map(at => `${at}: unresolved`),
    ...edges.filter(edge => edge.to.startsWith(ADAPTERS) && edge.from !== brainAdapterPath).map(edge => `${edge.from}:${edge.line}`)];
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

const adapterFixture = [
  'export function createCogneeBrainRoutes(config: unknown) { return config; }',
  'export const other = 1;',
  'const fallback = 2;',
  'export default fallback;',
].join('\n') + '\n';
const fixture = (extra: Record<string, string>) => new Map([[brainAdapterPath, adapterFixture],
  ['src/brain/adapters/other.ts', 'export function createCogneeBrainRoutes() { return 1; }\n'], ...Object.entries(extra)]);

void test('#576 the production reasoning worker is the only adapter importer, through one static named import', async () => {
  const files = await srcFiles();
  assert.equal(files.has('src/brain/closed-ports.ts'), false);
  assert.equal(existsSync(join(root, 'test/brain/closed-ports.test.ts')), false);
  assert.deepEqual(brainBoundaryViolations(files), []);
  assert.deepEqual(adapterImporters(files).map(at => at.split(':')[0]), [ENTRY]);
  const code = files.get(ENTRY);
  assert.ok(code);
  const source = ts.createSourceFile(ENTRY, code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const adapterImports = source.statements.filter(node => (ts.isImportDeclaration(node) || ts.isExportDeclaration(node))
    && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier) && node.moduleSpecifier.text.includes('adapters/'));
  assert.deepEqual(adapterImports.map(node => node.getText(source)),
    [`import { createCogneeBrainRoutes } from '${SPECIFIER}';`]);
  // The entry no longer names the C1 window or its ports.
  assert.doesNotMatch(code, /closed-ports|providerNotBound|V2_PILOT_C1_NOT_AFTER|C1-OD5/);
});

void test('#576 the approved static named import in the entry passes the Brain boundary', () => {
  assert.deepEqual(brainBoundaryViolations(fixture({ [ENTRY]: APPROVED + 'void createCogneeBrainRoutes;\n' })), []);
});

void test('#576 every other adapter import form or caller is refused by the Brain boundary', () => {
  const declareRequire = 'declare const require: (id: string) => unknown;\n';
  const forbidden: [string, string, string][] = [
    ['alias', ENTRY, `import { createCogneeBrainRoutes as routes } from '${SPECIFIER}';\nvoid routes;\n`],
    ['namespace', ENTRY, `import * as provider from '${SPECIFIER}';\nvoid provider;\n`],
    ['default', ENTRY, `import routes from '${SPECIFIER}';\nvoid routes;\n`],
    ['default plus named', ENTRY, `import routes, { createCogneeBrainRoutes } from '${SPECIFIER}';\nvoid routes; void createCogneeBrainRoutes;\n`],
    ['side effect', ENTRY, `import '${SPECIFIER}';\n`],
    ['type-only declaration', ENTRY, `import type { createCogneeBrainRoutes } from '${SPECIFIER}';\nexport type R = typeof createCogneeBrainRoutes;\n`],
    ['type-only specifier', ENTRY, `import { type createCogneeBrainRoutes } from '${SPECIFIER}';\nexport type R = typeof createCogneeBrainRoutes;\n`],
    ['second binding', ENTRY, `import { createCogneeBrainRoutes, other } from '${SPECIFIER}';\nvoid createCogneeBrainRoutes; void other;\n`],
    ['other export renamed to the factory name', ENTRY, `import { other as createCogneeBrainRoutes } from '${SPECIFIER}';\nvoid createCogneeBrainRoutes;\n`],
    ['other name', ENTRY, `import { other } from '${SPECIFIER}';\nvoid other;\n`],
    ['duplicate declaration', ENTRY, APPROVED + APPROVED.replace('createCogneeBrainRoutes }', 'createCogneeBrainRoutes as again }')
      + 'void createCogneeBrainRoutes; void again;\n'],
    ['repeated declaration', ENTRY, APPROVED + APPROVED + 'void createCogneeBrainRoutes;\n'],
    ['.js specifier', ENTRY, `import { createCogneeBrainRoutes } from '../brain/adapters/cognee.js';\nvoid createCogneeBrainRoutes;\n`],
    ['non-canonical specifier', ENTRY, `import { createCogneeBrainRoutes } from './../brain/adapters/cognee.ts';\nvoid createCogneeBrainRoutes;\n`],
    ['other adapter module', ENTRY, `import { createCogneeBrainRoutes } from '../brain/adapters/other.ts';\nvoid createCogneeBrainRoutes;\n`],
    ['re-export', ENTRY, `export { createCogneeBrainRoutes } from '${SPECIFIER}';\n`],
    ['import plus export star', ENTRY, APPROVED + 'void createCogneeBrainRoutes;\n' + `export * from '${SPECIFIER}';\n`],
    // F-01: the entry may not hand the factory on to another module, under any name.
    ['local re-export of the binding', ENTRY, APPROVED + 'export { createCogneeBrainRoutes };\n'],
    ['aliased local re-export', ENTRY, APPROVED + 'export { createCogneeBrainRoutes as routes };\n'],
    ['default export of the binding', ENTRY, APPROVED + 'export default createCogneeBrainRoutes;\n'],
    ['export of a const alias', ENTRY, APPROVED + 'export const routes = createCogneeBrainRoutes;\n'],
    ['re-export of a const alias', ENTRY, APPROVED + 'const routes = createCogneeBrainRoutes;\nexport { routes };\n'],
    ['exported wrapper', ENTRY, APPROVED + 'export function routes(config: unknown) { return createCogneeBrainRoutes(config); }\n'],
    ['export assignment', ENTRY, APPROVED + 'export = createCogneeBrainRoutes;\n'],
    ['dynamic import', ENTRY, `void import('${SPECIFIER}');\n`],
    ['computed dynamic import', ENTRY, `const target = '${SPECIFIER}';\nvoid import(target);\n`],
    ['require', ENTRY, declareRequire + `require('${SPECIFIER}');\n`],
    ['import equals require', ENTRY, `import routes = require('${SPECIFIER}');\nvoid routes;\n`],
    ['import type node', ENTRY, `export type R = typeof import('${SPECIFIER}');\n`],
    ['raw fetch in the entry', ENTRY, APPROVED + 'void createCogneeBrainRoutes;\nvoid fetch;\n'],
    ['provider literal in the entry', ENTRY, APPROVED + "void createCogneeBrainRoutes;\nconst name = 'cognee';\nvoid name;\n"],
    ['another entry', 'src/entry/goal.ts', APPROVED + 'void createCogneeBrainRoutes;\n'],
    ['the reasoning root', 'src/reasoning/root.ts', APPROVED + 'void createCogneeBrainRoutes;\n'],
    ['a Brain module', 'src/brain/gateway.ts', "import { createCogneeBrainRoutes } from './adapters/cognee.ts';\nvoid createCogneeBrainRoutes;\n"],
    ['a sibling adapter', `${ADAPTERS}helper.ts`, "import { other } from './cognee.ts';\nvoid other;\n"],
  ];
  const accepted = forbidden.filter(([, path, code]) => brainBoundaryViolations(fixture({ [path]: code })).length === 0)
    .map(([name]) => name);
  assert.deepEqual(accepted, [], 'forms accepted by the Brain boundary');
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

void test('C1P-F-07 follows ambient CommonJS require in a .cts file to the adapter and respects local shadowing', () => {
  const from = 'src/reasoning/load.cts';
  const target = '../brain/adapters/cognee.js';
  const files = new Map([[brainAdapterPath, 'export {};'], [from, [
    'declare function require(id: string): unknown;',
    `require('${target}');`,
    'const load = require;',
    `load('${target}');`,
    `function local(require: (id: string) => void) { require('${target}'); }`,
  ].join('\n')]]);
  assert.deepEqual(adapterImporters(files), [2, 4].map(line => `${from}:${line}`));
});

void test('C1P-F-08 reports an unresolved import when a for-of array can change', () => {
  const from = 'src/reasoning/loop.ts';
  for (const mutation of [
    "targets.push('../brain/adapters/cognee.ts');",
    "const alias = targets; alias[0] = '../brain/adapters/cognee.ts';",
  ]) {
    const files = new Map([[from, [
      "const targets = ['./safe.ts'];",
      mutation,
      'for (const target of targets) { const name = target; void import(name); }',
    ].join('\n')]]);
    assert.deepEqual(adapterImporters(files), [`${from}:3: unresolved`], mutation);
    assert.ok(brainBoundaryViolations(files).includes(`${from}:3: provider SDK, MCP or unapproved module boundary`));
  }
});

void test('source collection includes every TypeScript extension checked by the Brain boundary', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'entry-brain-pin-'));
  try {
    const names = ['fixture.ts', 'fixture.tsx', 'fixture.mts', 'fixture.cts', 'ignored.js'];
    await Promise.all(names.map(name => writeFile(join(directory, name), '')));
    assert.deepEqual((await sources(directory)).map(path => path.slice(directory.length + 1)).sort(),
      ['fixture.cts', 'fixture.mts', 'fixture.ts', 'fixture.tsx']);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
