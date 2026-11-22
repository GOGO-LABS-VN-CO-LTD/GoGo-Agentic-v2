import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, normalize } from 'node:path';
import { pathToFileURL } from 'node:url';
import ts from 'typescript';
import { repoRoot, runCheck, typescriptPath } from './inputs.ts';

// G5 phase 1 (#18/#19): the execution mechanism stays behind the policy port until V2-014 is
// accepted. No production module outside src/execution/internal may reach it, directly or through
// a barrel, re-export, dynamic import or require, and production never loads a test entry.
export const internalRoot = 'src/execution/internal/';
// Integration with 014 names the single approved adapter here; review must see that change.
export const approvedInternalImporters: ReadonlySet<string> = new Set<string>();

const isProduction = (path: string) => path.startsWith('src/') && !path.startsWith(internalRoot);
const forbidden = (path: string) => path.startsWith(internalRoot) || path.startsWith('test/');

type Edge = { target: string | null; specifier: string; line: number };

function moduleEdges(path: string, source: ts.SourceFile, resolve: (specifier: string) => string | null | undefined): Edge[] {
  const edges: Edge[] = [];
  // A specifier is static when it is a string literal or a module-level const bound to one.
  const constants = new Map<string, string>();
  for (const statement of source.statements) {
    if (!ts.isVariableStatement(statement) || !(statement.declarationList.flags & ts.NodeFlags.Const)) continue;
    for (const declaration of statement.declarationList.declarations) {
      let initializer = declaration.initializer;
      while (initializer && (ts.isAsExpression(initializer) || ts.isSatisfiesExpression(initializer)
        || ts.isParenthesizedExpression(initializer))) initializer = initializer.expression;
      if (ts.isIdentifier(declaration.name) && initializer && ts.isStringLiteralLike(initializer)) {
        constants.set(declaration.name.text, initializer.text);
      }
    }
  }
  // A name declared more than once in the file could be shadowed, so it is not treated as static.
  const declared = new Map<string, number>();
  const count = (node: ts.Node) => {
    if ((ts.isVariableDeclaration(node) || ts.isParameter(node) || ts.isBindingElement(node) || ts.isFunctionDeclaration(node)
        || ts.isClassDeclaration(node) || ts.isImportSpecifier(node) || ts.isImportClause(node) || ts.isNamespaceImport(node))
        && node.name && ts.isIdentifier(node.name)) declared.set(node.name.text, (declared.get(node.name.text) ?? 0) + 1);
    ts.forEachChild(node, count);
  };
  count(source);
  for (const name of constants.keys()) if (declared.get(name) !== 1) constants.delete(name);
  const add = (node: ts.Node, specifier: ts.Expression | undefined) => {
    const line = source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1;
    const text = specifier && (ts.isStringLiteralLike(specifier) ? specifier.text
      : ts.isIdentifier(specifier) ? constants.get(specifier.text) : undefined);
    if (text === undefined) {
      edges.push({ target: null, specifier: specifier ? specifier.getText(source) : '<missing>', line });
      return;
    }
    const target = resolve(text);
    if (target !== undefined) edges.push({ target, specifier: text, line });
  };
  const visit = (node: ts.Node) => {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier) add(node, node.moduleSpecifier);
    else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) {
      add(node, node.moduleReference.expression);
    } else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument)) {
      add(node, node.argument.literal);
    } else if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const loader = callee.kind === ts.SyntaxKind.ImportKeyword
        || (ts.isIdentifier(callee) && callee.text === 'require')
        || (ts.isPropertyAccessExpression(callee) && ['require', 'resolve'].includes(callee.name.text)
          && (callee.name.text === 'require' || ts.isMetaProperty(callee.expression)))
        || (ts.isCallExpression(callee) && ts.isIdentifier(callee.expression) && callee.expression.text === 'createRequire');
      if (loader) add(node, node.arguments[0]);
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return edges;
}

export function executionBoundaryViolations(files: ReadonlyMap<string, string>,
  approved: ReadonlySet<string> = approvedInternalImporters): string[] {
  const options: ts.CompilerOptions = {
    module: ts.ModuleKind.NodeNext, moduleResolution: ts.ModuleResolutionKind.NodeNext, allowImportingTsExtensions: true, noEmit: true,
  };
  const host: ts.ModuleResolutionHost = {
    fileExists: name => files.has(name.replace(/^\//, '')),
    readFile: name => files.get(name.replace(/^\//, '')),
    directoryExists: name => [...files.keys()].some(path => path.startsWith(name.replace(/^\/|\/$/g, '') + '/')),
    getCurrentDirectory: () => '/',
  };
  const graph = new Map<string, Edge[]>();
  for (const [path, code] of files) {
    if (!typescriptPath.test(path)) continue;
    const source = ts.createSourceFile(path, code, ts.ScriptTarget.Latest, true);
    // undefined = a package or builtin, null = cannot be resolved statically.
    const resolve = (specifier: string): string | null | undefined => {
      if (specifier.startsWith('.') || specifier.startsWith('/') || specifier.startsWith('#') || specifier.startsWith('file:')) {
        if (!specifier.startsWith('.')) return null;
        const direct = normalize(join(dirname(path), specifier));
        if (files.has(direct)) return direct;
        const resolved = ts.resolveModuleName(specifier, '/' + path, options, host).resolvedModule?.resolvedFileName;
        return resolved ? resolved.replace(/^\//, '') : null;
      }
      return undefined;
    };
    graph.set(path, moduleEdges(path, source, resolve));
  }

  const failures: string[] = [];
  for (const [path, edges] of graph) {
    if (!isProduction(path)) continue;
    for (const edge of edges) {
      if (edge.target === null) failures.push(`${path}:${edge.line}: module loader cannot be resolved statically (${edge.specifier})`);
    }
    // Follow production-only edges so a barrel or re-export chain is reported at every entry it exposes.
    const seen = new Set<string>([path]);
    const queue: { file: string; chain: string[] }[] = [{ file: path, chain: [path] }];
    while (queue.length) {
      const { file, chain } = queue.shift() ?? { file: '', chain: [] };
      for (const edge of graph.get(file) ?? []) {
        if (!edge.target) continue;
        if (forbidden(edge.target) && !(approved.has(file) && edge.target.startsWith(internalRoot))) {
          failures.push(`${path}: reaches ${edge.target} via ${[...chain, edge.target].join(' -> ')}`);
        } else if (isProduction(edge.target) && !seen.has(edge.target)) {
          seen.add(edge.target);
          queue.push({ file: edge.target, chain: [...chain, edge.target] });
        }
      }
    }
  }
  return failures;
}

function sourceFiles(root: string, dir: string): [string, string][] {
  return readdirSync(join(root, dir), { withFileTypes: true }).flatMap(entry => {
    const path = join(dir, entry.name);
    if (entry.isSymbolicLink()) throw new Error(`Cannot inspect symlink: ${path}`);
    if (entry.isDirectory()) return entry.name === 'node_modules' ? [] : sourceFiles(root, path);
    return typescriptPath.test(path) ? [[path, readFileSync(join(root, path), 'utf8')]] : [];
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runCheck(() => {
    const root = repoRoot();
    const failures = executionBoundaryViolations(new Map(['src', 'test', 'tools'].flatMap(dir => sourceFiles(root, dir))));
    if (failures.length) throw new Error(failures.join('\n'));
  });
}
