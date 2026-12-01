import { builtinModules } from 'node:module';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, isAbsolute, join, normalize, relative, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import ts from 'typescript';
import { repoRoot, runCheck, typescriptPath } from './inputs.ts';

// G5 phase 1 (#18/#19): the execution mechanism stays behind the policy port until the approved
// adapter is wired. No production module may reach src/execution/internal or a test entry through
// any local module (src/, tools/ or elsewhere), directly or through a barrel, re-export, dynamic
// import, require, an aliased loader or a bare specifier that resolves to a local file. A loader
// the guard cannot resolve statically fails the check.
export const internalRoot = 'src/execution/internal/';
// Integration with 014 names the single approved adapter here; review must see that change.
export const approvedInternalImporters: ReadonlySet<string> = new Set(['src/execution/adapter.ts']);

const isProduction = (path: string) => path.startsWith('src/') && !path.startsWith(internalRoot);
const forbidden = (path: string) => path.startsWith(internalRoot) || path.startsWith('test/');
const builtins = new Set(builtinModules);

// external = a builtin or an installed package; local = a repository path; null = unknown.
export type BareResolution = { kind: 'external' } | { kind: 'local'; path: string } | null;
export type BareResolver = (specifier: string, from: string) => BareResolution;
type Edge = { target: string | null; specifier: string; line: number };

function moduleEdges(source: ts.SourceFile, resolve: (specifier: string) => string | null | undefined): Edge[] {
  const edges: Edge[] = [];
  const line = (node: ts.Node) => source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1;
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
    const text = specifier && (ts.isStringLiteralLike(specifier) ? specifier.text
      : ts.isIdentifier(specifier) ? constants.get(specifier.text) : undefined);
    if (text === undefined) {
      edges.push({ target: null, specifier: specifier ? specifier.getText(source) : '<missing>', line: line(node) });
      return;
    }
    const target = resolve(text);
    if (target !== undefined) edges.push({ target, specifier: text, line: line(node) });
  };
  const unresolved = (node: ts.Node, label: string) => edges.push({ target: null, specifier: label, line: line(node) });
  // `const load = createRequire(import.meta.url)` makes `load` a loader whose calls are checked.
  const factoryNames = new Set(['createRequire']);
  const moduleBindings = new Set<string>();
  for (const statement of source.statements) {
    if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier)
        || !['module', 'node:module'].includes(statement.moduleSpecifier.text)) continue;
    const clause = statement.importClause;
    if (clause?.name) moduleBindings.add(clause.name.text);
    const bindings = clause?.namedBindings;
    if (bindings && ts.isNamespaceImport(bindings)) moduleBindings.add(bindings.name.text);
    if (bindings && ts.isNamedImports(bindings)) {
      for (const specifier of bindings.elements) {
        if ((specifier.propertyName ?? specifier.name).text === 'createRequire') factoryNames.add(specifier.name.text);
      }
    }
  }
  const isFactory = (node: ts.Node) => (ts.isIdentifier(node) && factoryNames.has(node.text))
    || (ts.isPropertyAccessExpression(node) && node.name.text === 'createRequire'
      && ts.isIdentifier(node.expression) && moduleBindings.has(node.expression.text));
  const factories = new Set<string>();
  for (const statement of source.statements) {
    if (!ts.isVariableStatement(statement) || !(statement.declarationList.flags & ts.NodeFlags.Const)) continue;
    for (const declaration of statement.declarationList.declarations) {
      const initializer = declaration.initializer;
      if (ts.isIdentifier(declaration.name) && initializer && ts.isCallExpression(initializer)
          && isFactory(initializer.expression)
          && declared.get(declaration.name.text) === 1) factories.add(declaration.name.text);
    }
  }
  const isLoaderName = (node: ts.Node) => (ts.isIdentifier(node) && (node.text === 'require' || factories.has(node.text)))
    || (ts.isPropertyAccessExpression(node) && node.name.text === 'require')
    || (ts.isPropertyAccessExpression(node) && node.name.text === 'resolve' && ts.isMetaProperty(node.expression));
  const callee = (node: ts.Node) => ts.isCallExpression(node.parent) && node.parent.expression === node;
  const declarationName = (node: ts.Node) => {
    const parent = node.parent;
    return ts.isImportSpecifier(parent) || ts.isExportSpecifier(parent) || ts.isImportClause(parent)
      || (ts.isPropertyAccessExpression(parent) && parent.name === node)
      || (('name' in parent) && (parent as { name?: ts.Node }).name === node);
  };
  const visit = (node: ts.Node) => {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier) add(node, node.moduleSpecifier);
    else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) {
      add(node, node.moduleReference.expression);
    } else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument)) {
      add(node, node.argument.literal);
    } else if (ts.isCallExpression(node)) {
      const target = node.expression;
      if (target.kind === ts.SyntaxKind.ImportKeyword || isLoaderName(target)
          || (ts.isCallExpression(target) && isFactory(target.expression))) {
        add(node, node.arguments[0]);
      }
      // Code built at run time can load anything.
      if (ts.isIdentifier(target) && (target.text === 'eval' || target.text === 'Function')) unresolved(node, `${target.text}()`);
    } else if (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'Function') {
      unresolved(node, 'new Function()');
    }
    // A loader passed around as a value (alias, argument, property) escapes static checking.
    if (isLoaderName(node) && !callee(node) && !declarationName(node)) unresolved(node, `${node.getText(source)} used as a value`);
    // The factory may only be called, and its result only bound to a checked const.
    if (isFactory(node) && !declarationName(node) && !(callee(node) && (callee(node.parent)
        || (ts.isVariableDeclaration(node.parent.parent) && ts.isIdentifier(node.parent.parent.name)
          && factories.has(node.parent.parent.name.text))))) {
      unresolved(node, 'createRequire result escapes static checking');
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return edges;
}

function memoryBareResolver(): BareResolver {
  return specifier => specifier.startsWith('node:') || builtins.has(specifier) ? { kind: 'external' } : null;
}

export function executionBoundaryViolations(files: ReadonlyMap<string, string>,
  approved: ReadonlySet<string> = approvedInternalImporters, resolveBare: BareResolver = memoryBareResolver()): string[] {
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
      if (specifier.startsWith('.')) {
        const direct = normalize(join(dirname(path), specifier));
        if (files.has(direct)) return direct;
        const resolved = ts.resolveModuleName(specifier, '/' + path, options, host).resolvedModule?.resolvedFileName;
        return resolved ? resolved.replace(/^\//, '') : null;
      }
      if (specifier.startsWith('/') || specifier.startsWith('file:')) return null;
      const bare = resolveBare(specifier, path);
      return bare === null ? null : bare.kind === 'external' ? undefined : bare.path;
    };
    graph.set(path, moduleEdges(source, resolve));
  }

  const failures = new Set<string>();
  for (const [path] of graph) {
    if (!isProduction(path)) continue;
    // Follow every local module reachable from this production entry, including tools/ or any other
    // local directory, so a barrel or bridge chain is reported at every entry it exposes.
    const seen = new Set<string>([path]);
    const queue: { file: string; chain: string[] }[] = [{ file: path, chain: [path] }];
    while (queue.length) {
      const { file, chain } = queue.shift() ?? { file: '', chain: [] };
      for (const edge of graph.get(file) ?? []) {
        if (!edge.target) {
          failures.add(`${file}:${edge.line}: module loader cannot be resolved statically (${edge.specifier})`);
          continue;
        }
        if (forbidden(edge.target) && !(approved.has(file) && edge.target.startsWith(internalRoot))) {
          failures.add(`${path}: reaches ${edge.target} via ${[...chain, edge.target].join(' -> ')}`);
        } else if (!forbidden(edge.target) && !seen.has(edge.target)) {
          seen.add(edge.target);
          if (!graph.has(edge.target)) failures.add(`${file}:${edge.line}: local module is not inspectable (${edge.target})`);
          else queue.push({ file: edge.target, chain: [...chain, edge.target] });
        }
      }
    }
  }
  return [...failures];
}

// Resolve bare specifiers with the repository's own tsconfig: a package in node_modules is
// external, a local file is an edge, anything else is unknown.
export function repositoryBareResolver(root: string): BareResolver {
  const parsed = ts.getParsedCommandLineOfConfigFile(join(root, 'tsconfig.json'), {}, {
    ...ts.sys, onUnRecoverableConfigFileDiagnostic: diagnostic => { throw new Error(ts.flattenDiagnosticMessageText(diagnostic.messageText, ' ')); },
  });
  if (!parsed) throw new Error('Cannot read tsconfig.json');
  return (specifier, from) => {
    if (specifier.startsWith('node:') || builtins.has(specifier)) return { kind: 'external' };
    const resolved = ts.resolveModuleName(specifier, join(root, from), parsed.options, ts.sys).resolvedModule;
    if (!resolved) return null;
    const local = relative(root, resolved.resolvedFileName);
    if (resolved.isExternalLibraryImport || local.split(sep).includes('node_modules')) return { kind: 'external' };
    return isAbsolute(local) || local.startsWith('..') ? null : { kind: 'local', path: local.split(sep).join('/') };
  };
}

function sourceFiles(root: string, dir: string): [string, string][] {
  return readdirSync(join(root, dir), { withFileTypes: true }).flatMap(entry => {
    const path = join(dir, entry.name);
    if (entry.isSymbolicLink()) throw new Error(`Cannot inspect symlink: ${path}`);
    if (entry.isDirectory()) return entry.name === 'node_modules' || entry.name === 'dist' ? [] : sourceFiles(root, path);
    return typescriptPath.test(path) ? [[path, readFileSync(join(root, path), 'utf8')]] : [];
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runCheck(() => {
    const root = repoRoot();
    const local = readdirSync(root, { withFileTypes: true })
      .filter(entry => entry.isDirectory() && !entry.name.startsWith('.') && !['node_modules', 'dist'].includes(entry.name))
      .map(entry => entry.name);
    const files = new Map([...local.flatMap(dir => sourceFiles(root, dir)),
      ...readdirSync(root).filter(name => typescriptPath.test(name)).map(name => [name, readFileSync(join(root, name), 'utf8')] as [string, string])]);
    const failures = executionBoundaryViolations(files, approvedInternalImporters, repositoryBareResolver(root));
    if (failures.length) throw new Error(failures.join('\n'));
  });
}
