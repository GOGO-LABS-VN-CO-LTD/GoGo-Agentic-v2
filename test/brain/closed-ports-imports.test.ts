import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { dirname, join as joinPosix, normalize } from 'node:path/posix';
import { test } from 'node:test';
import ts from 'typescript';
import { brainBoundaryViolations } from '../../tools/check-brain-boundary.ts';

// G4 R3.9 (e)(2). While src/brain/closed-ports.ts exists, only the pilot entry (R3.9 (f), not on develop yet) may
// import it, and no src module outside src/brain/adapters/ imports an adapter — the same rule as
// tools/check-brain-boundary.ts `moduleAllowed`, which this test does not relax. The G8 PR that relaxes the adapter rule
// deletes closed-ports.ts and this test with it.
const CLOSED_PORTS = 'src/brain/closed-ports.ts';
const ENTRY = 'src/entry/reasoning-worker.ts';
const ADAPTERS = 'src/brain/adapters/';
const root = join(import.meta.dirname, '../..');

type Edge = { from: string; to: string; line: number };

// Every module reference by AST, never by text (a comment may name the module): import, `import type`,
// `export … from`, `import x = require(…)`, `import(…)` and `require(…)`. A specifier that is neither a string literal
// nor a top-level const bound to one is reported: the pin cannot see where it points.
function moduleEdges(files: ReadonlyMap<string, string>): { edges: Edge[]; unresolved: string[] } {
  const edges: Edge[] = [];
  const unresolved: string[] = [];
  for (const [path, code] of files) {
    const source = ts.createSourceFile(path, code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    // A top-level `const name = '<literal>'` is followed, as check-brain-boundary does for its module check.
    const constants = new Map<string, string>();
    for (const statement of source.statements) {
      if (!ts.isVariableStatement(statement) || !(statement.declarationList.flags & ts.NodeFlags.Const)) continue;
      for (const declaration of statement.declarationList.declarations) {
        if (ts.isIdentifier(declaration.name) && declaration.initializer && ts.isStringLiteralLike(declaration.initializer)) {
          constants.set(declaration.name.text, declaration.initializer.text);
        }
      }
    }
    const add = (node: ts.Node, expression: ts.Expression | undefined) => {
      const { line } = source.getLineAndCharacterOfPosition(node.getStart(source));
      const named = expression && ts.isIdentifier(expression) ? constants.get(expression.text) : undefined;
      const specifier = named === undefined ? expression : ts.factory.createStringLiteral(named);
      if (!specifier || !ts.isStringLiteralLike(specifier)) {
        unresolved.push(`${path}:${line + 1}`);
        return;
      }
      if (!specifier.text.startsWith('.')) return;
      edges.push({ from: path, to: normalize(joinPosix(dirname(path), specifier.text)), line: line + 1 });
    };
    const visit = (node: ts.Node) => {
      if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier) add(node, node.moduleSpecifier);
      if (ts.isExternalModuleReference(node)) add(node, node.expression);
      if (ts.isCallExpression(node) && (node.expression.kind === ts.SyntaxKind.ImportKeyword
          || (ts.isIdentifier(node.expression) && node.expression.text === 'require'))) add(node, node.arguments[0]);
      if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument)) add(node, node.argument.literal);
      ts.forEachChild(node, visit);
    };
    visit(source);
  }
  return { edges, unresolved };
}

function pinViolations(files: ReadonlyMap<string, string>): string[] {
  const { edges, unresolved } = moduleEdges(files);
  const failures = unresolved.map(at => `${at}: module specifier is not a string literal`);
  for (const { from, to, line } of edges) {
    if (to === CLOSED_PORTS && from !== ENTRY) failures.push(`${from}:${line}: imports ${CLOSED_PORTS}`);
    if (to.startsWith(ADAPTERS) && !from.startsWith(ADAPTERS)) failures.push(`${from}:${line}: imports adapter ${to}`);
  }
  return failures;
}

async function sources(directory: string): Promise<string[]> {
  const entries = await readdir(directory, { withFileTypes: true });
  const nested = await Promise.all(entries.map(entry => entry.isDirectory()
    ? sources(join(directory, entry.name)) : Promise.resolve(entry.name.endsWith('.ts') ? [join(directory, entry.name)] : [])));
  return nested.flat();
}

async function srcFiles() {
  const paths = await sources(join(root, 'src'));
  return new Map(await Promise.all(paths.map(async file =>
    [relative(root, file).split('\\').join('/'), await readFile(file, 'utf8')] as const)));
}

void test('only the pilot entry may import the closed ports, and no src module outside the adapters imports an adapter', async () => {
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
  // A top-level const specifier is followed; a computed one is reported rather than skipped.
  assert.match(pinViolations(new Map([...base, ['src/reasoning/x.ts', "const m = '../brain/closed-ports.ts'; void import(m);\n"]]))[0] ?? '',
    /imports src\/brain\/closed-ports\.ts/);
  assert.match(pinViolations(new Map([...base, ['src/reasoning/x.ts', "const m = '../brain/' + 'closed-ports.ts'; void import(m);\n"]]))[0] ?? '',
    /not a string literal/);
  // The entry may import the closed ports; an adapter may import from the adapters directory.
  assert.deepEqual(pinViolations(new Map([...base, [ENTRY, "import { providerNotBound } from '../brain/closed-ports.ts';\n"],
    [`${ADAPTERS}helper.ts`, "import { a } from './cognee.ts';\n"]])), []);
  // The repository boundary check refuses the same value import of an adapter: the pin is not looser than it.
  const adapterImport = new Map([...base, ['src/reasoning/root.ts', "import { a } from '../brain/adapters/cognee.ts';\nvoid a;\n"]]);
  assert.ok(brainBoundaryViolations(adapterImport).some(message => message.startsWith('src/reasoning/root.ts:1:')));
});
