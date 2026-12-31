import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, normalize } from 'node:path';
import { pathToFileURL } from 'node:url';
import ts from 'typescript';
import { javascriptPath, repoRoot, runCheck, typescriptPath } from './inputs.ts';

export const brainAdapterPath = 'src/brain/adapters/cognee.ts';
// #576, Owner 2026-12-25: the production reasoning worker binds the real G8 route factory. This is the only adapter
// import outside the adapter: one static named import of `createCogneeBrainRoutes` with this exact specifier, in this
// file, once, in a file that exports nothing. Dynamic import, re-export, raw transport and every other caller stay forbidden.
const entryRoutesPath = 'src/entry/reasoning-worker.ts';
const entryRoutesSpecifier = '../brain/adapters/cognee.ts';

function entryRoutesImport(path: string, node: ts.Node, source: ts.SourceFile): node is ts.ImportDeclaration {
  if (path !== entryRoutesPath || !ts.isImportDeclaration(node) || !ts.isStringLiteral(node.moduleSpecifier)
      || node.moduleSpecifier.text !== entryRoutesSpecifier) return false;
  const clause = node.importClause;
  const named = clause?.namedBindings;
  if (!clause || clause.isTypeOnly || clause.name || !named || !ts.isNamedImports(named) || named.elements.length !== 1) return false;
  const element = named.elements[0];
  if (!element || element.isTypeOnly || element.propertyName || element.name.text !== 'createCogneeBrainRoutes') return false;
  // The entry may not hand the factory on, under any name: it exports nothing at all (F-01).
  const exported = source.statements.some(statement => ts.isExportDeclaration(statement) || ts.isExportAssignment(statement)
    || (ts.canHaveModifiers(statement) && !!ts.getModifiers(statement)?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword)));
  return !exported && source.statements.filter(statement => (ts.isImportDeclaration(statement) || ts.isExportDeclaration(statement))
    && statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier)
    && statement.moduleSpecifier.text === entryRoutesSpecifier).length === 1;
}
const applicationPackages = new Set([
  'zod', 'pg', '@grpc/grpc-js', '@langchain/langgraph', '@langchain/core/messages',
  '@temporalio/activity', '@temporalio/client', '@temporalio/worker', '@temporalio/workflow',
  'node:child_process', 'node:crypto', 'node:dns/promises', 'node:events', 'node:fs', 'node:fs/promises',
  'node:path', 'node:sqlite', 'node:timers/promises', 'node:url',
]);
const localSockets = new Set(['src/launcher/container-entry.ts', 'src/launcher/egress.ts']);
const brokerNativeAuth = 'src/brain/broker-native-auth.ts';
const brokerListener = 'src/brain/broker-ipc-server.ts';
const brokerModules = new Map<string, ReadonlySet<string>>([
  ['src/brain/broker-ipc-wire.ts', new Set(['node:tls'])],
  ['src/brain/broker-ipc-client.ts', new Set(['node:tls'])],
  [brokerListener, new Set(['node:tls', 'node:net'])],
  [brokerNativeAuth, new Set(['node:https', 'node:net'])],
  ['src/brain/ingress-ipc-client.ts', new Set(['node:tls'])],
  // tgp1b-adapter.md: the worker's one client of the planner provider adapter (the adapter itself lives outside src/).
  ['src/reasoning/planner-ipc-client.ts', new Set(['node:tls'])],
  // I6d slice 2: the worker's one client of the receipt verifier (the verifier lives outside src/).
  ['src/reasoning/receipt-verify-client.ts', new Set(['node:tls'])],
  // tgp1b-i6c-design.md §1: the worker's one client of the critique attester (the attester lives outside src/).
  ['src/reasoning/critique-attester-client.ts', new Set(['node:tls'])],
  // Owner 2026-12-26: the worker's one client of the GitHub snapshot reader (the reader lives outside src/).
  ['src/context/snapshot-ipc-client.ts', new Set(['node:tls'])],
  ['src/brain/ingress-ipc-server.ts', new Set(['node:tls', 'node:net', 'node:https'])],
  // I6d 5c-1 (tgp1b-i6d5c-shape.md): the control process's one Bot API client (api.telegram.org); no other module carries it.
  ['src/telegram/bot-api-https.ts', new Set(['node:https'])],
]);
const openRouterTransport = new Set(['src/reasoning/api-turn.ts']);
const ambientObject = /^(?:globalThis|global|window|self|navigator)$/;
const rawTransport = /^(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)$/;
const providerLiteral = /\b(?:cognee|brain-net)\b|https?:\/\/(?:[\w-]+\.)*(?:openrouter\.ai|openai\.com|anthropic\.com|cohere\.ai|pinecone\.io)\b/i;
const sqlKeyword = /\b(?:select|with|insert|update|delete|merge|truncate|alter|create|drop|copy|join|from|lock|table)\b/i;
const chunks = /\bv2\s*\.\s*chunks\b|\b(?:from|join|into|update|table|copy|truncate)\s+(?:only\s+)?chunks\b/i;
const searchSql = /(?:@@|<=>|<->|<#>|<\+>|<~>|<%>)|\b(?:tsvector|tsquery|\w+_tsquery|to_tsvector|ts_rank(?:_cd)?|setweight|cosine_distance|l2_distance|inner_product|similarity|word_similarity|hnsw|ivfflat)\b/i;
const searchCode = /^(?:cosineSimilarity|dotProduct|euclideanDistance|bm25|vectorSearch|lexicalSearch|embeddingSearch)$/i;

function alternatives(checker: ts.TypeChecker, expression: ts.Expression, context: 'value' | 'module' = 'value', depth = 0): string[] | undefined {
  if (depth > 20) return;
  const next = (item: ts.Expression) => alternatives(checker, item, context, depth + 1);
  function combine(left: string[] | undefined, right: string[] | undefined) {
    if (!left || !right || left.length * right.length > 32) return;
    return left.flatMap(a => right.map(b => a + b));
  }
  if (ts.isStringLiteralLike(expression)) return [expression.text];
  if (ts.isParenthesizedExpression(expression) || ts.isAsExpression(expression) || ts.isSatisfiesExpression(expression)) {
    return next(expression.expression);
  }
  if (ts.isConditionalExpression(expression)) {
    const left = next(expression.whenTrue);
    const right = next(expression.whenFalse);
    if (left && right) return [...left, ...right];
  }
  if (ts.isTemplateExpression(expression)) {
    let result: string[] | undefined = [expression.head.text];
    for (const part of expression.templateSpans) result = combine(result, next(part.expression)?.map(s => s + part.literal.text));
    return result;
  }
  if (ts.isBinaryExpression(expression) && expression.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    return combine(next(expression.left), next(expression.right));
  }
  if (ts.isIdentifier(expression)) {
    let symbol = checker.getSymbolAtLocation(expression);
    if (symbol && (symbol.flags & ts.SymbolFlags.Alias)) symbol = checker.getAliasedSymbol(symbol);
    const declaration = symbol?.valueDeclaration;
    if (declaration && ts.isVariableDeclaration(declaration) && declaration.initializer
        && ts.isVariableDeclarationList(declaration.parent) && (declaration.parent.flags & ts.NodeFlags.Const)) {
      return next(declaration.initializer);
    }
    // A named array's initializer cannot prove its contents at a later module load.
    if (context !== 'module' && declaration && ts.isVariableDeclaration(declaration) && ts.isVariableDeclarationList(declaration.parent)
        && declaration.parent.flags & ts.NodeFlags.Const && ts.isForOfStatement(declaration.parent.parent)) {
      const loop = declaration.parent.parent;
      const list = checker.getSymbolAtLocation(loop.expression)?.valueDeclaration;
      if (list && ts.isVariableDeclaration(list) && list.initializer && ts.isArrayLiteralExpression(list.initializer)) {
        const options = list.initializer.elements.map(next);
        if (options.length <= 32 && options.every(option => option?.length === 1)) return options.flatMap(option => option ?? []);
      }
    }
  }
  if (ts.isCallExpression(expression) && ts.isPropertyAccessExpression(expression.expression)
      && expression.expression.name.text === 'join' && ts.isArrayLiteralExpression(expression.expression.expression)) {
    const separator = expression.arguments[0] ? next(expression.arguments[0]) : [','];
    if (separator?.length !== 1) return;
    let result: string[] | undefined = [''];
    for (const [index, element] of expression.expression.expression.elements.entries()) {
      result = combine(result, next(element)?.map(s => (index ? separator[0] : '') + s));
    }
    return result;
  }
}

type Boundary = 'loader' | 'loaderFactory' | 'sql' | 'transport' | 'globalObject' | 'computed';

function resolvedSymbol(checker: ts.TypeChecker, symbol: ts.Symbol | undefined) {
  return symbol && (symbol.flags & ts.SymbolFlags.Alias) ? checker.getAliasedSymbol(symbol) : symbol;
}

function immutable(declaration: ts.VariableDeclaration) {
  return ts.isVariableDeclarationList(declaration.parent) && !!(declaration.parent.flags & ts.NodeFlags.Const);
}

function bindingNames(checker: ts.TypeChecker, element: ts.BindingElement) {
  const key = element.propertyName ?? element.name;
  if (ts.isIdentifier(key) || ts.isStringLiteralLike(key)) return [key.text];
  if (ts.isComputedPropertyName(key)) return alternatives(checker, key.expression);
}

function propertyBoundaries(checker: ts.TypeChecker, receiver: ts.Expression | ts.BindingPattern, names: readonly string[] | undefined,
  seen: ReadonlySet<ts.Symbol>): Boundary[] {
  const pattern = ts.isObjectBindingPattern(receiver) || ts.isArrayBindingPattern(receiver);
  const global = !pattern && boundaries(checker, receiver, seen).includes('globalObject');
  if (!names?.length) return global ? ['computed', 'transport'] : ['computed'];
  return names.flatMap((name): Boundary[] => {
    if (name === 'query') return ['sql'];
    if (name === 'require' || name === 'getBuiltinModule') return ['loader'];
    if (name === 'createRequire') return ['loaderFactory'];
    if (rawTransport.test(name)) return ['transport'];
    if (global && ambientObject.test(name)) return ['globalObject'];
    const target = symbolBoundaries(checker, checker.getPropertyOfType(checker.getTypeAtLocation(receiver), name), seen);
    return pattern && !target.length ? ['computed'] : target;
  });
}

function boundaries(checker: ts.TypeChecker, expression: ts.Expression, seen: ReadonlySet<ts.Symbol> = new Set()): Boundary[] {
  if (ts.isParenthesizedExpression(expression) || ts.isAsExpression(expression) || ts.isTypeAssertionExpression(expression)
      || ts.isNonNullExpression(expression) || ts.isSatisfiesExpression(expression)) {
    return boundaries(checker, expression.expression, seen);
  }
  if (ts.isConditionalExpression(expression)) {
    return [...boundaries(checker, expression.whenTrue, seen), ...boundaries(checker, expression.whenFalse, seen)];
  }
  if (ts.isCallExpression(expression)) {
    return boundaries(checker, expression.expression, seen).includes('loaderFactory') ? ['loader'] : [];
  }
  if (ts.isPropertyAccessExpression(expression)) {
    return propertyBoundaries(checker, expression.expression, [expression.name.text], seen);
  }
  if (ts.isElementAccessExpression(expression)) {
    return propertyBoundaries(checker, expression.expression, alternatives(checker, expression.argumentExpression), seen);
  }
  if (ts.isIdentifier(expression)) {
    const symbol = ts.isShorthandPropertyAssignment(expression.parent)
      ? checker.getShorthandAssignmentValueSymbol(expression.parent)
      : checker.getSymbolAtLocation(expression);
    if (!symbol || !symbol.declarations?.length) {
      if (expression.text === 'require') return ['loader'];
      if (rawTransport.test(expression.text)) return ['transport'];
      if (ambientObject.test(expression.text)) return ['globalObject'];
    }
    const imported = symbol?.declarations?.find(ts.isImportSpecifier);
    if (imported && (imported.propertyName ?? imported.name).text === 'createRequire'
        && ts.isImportDeclaration(imported.parent.parent.parent)
        && ts.isStringLiteral(imported.parent.parent.parent.moduleSpecifier)
        && imported.parent.parent.parent.moduleSpecifier.text === 'node:module') return ['loaderFactory'];
    return symbolBoundaries(checker, symbol, seen);
  }
  return [];
}

function declaresAmbientContext(node: ts.Node): boolean {
  if (ts.isSourceFile(node)) return node.isDeclarationFile;
  return ts.canHaveModifiers(node) && !!ts.getModifiers(node)?.some(modifier => modifier.kind === ts.SyntaxKind.DeclareKeyword);
}

function symbolBoundaries(checker: ts.TypeChecker, candidate: ts.Symbol | undefined, seen: ReadonlySet<ts.Symbol>): Boundary[] {
  const symbol = resolvedSymbol(checker, candidate);
  if (!symbol || seen.has(symbol)) return [];
  const next = new Set([...seen, symbol]);
  const declaration = symbol.valueDeclaration;
  if (symbol.name === 'require' && declaration && (ts.isVariableDeclaration(declaration) || ts.isFunctionDeclaration(declaration))
      && ts.findAncestor(declaration, declaresAmbientContext)) {
    return ['loader'];
  }
  if (declaration && ts.isVariableDeclaration(declaration) && declaration.initializer && immutable(declaration)) {
    return boundaries(checker, declaration.initializer, next);
  }
  if (declaration && ts.isBindingElement(declaration)) {
    const pattern = declaration.parent;
    let owner = pattern.parent;
    while (ts.isBindingElement(owner)) owner = owner.parent.parent;
    if (ts.isParameter(owner)) {
      // Callers can supply a value even when the parameter or element has a default.
      const names = ts.isObjectBindingPattern(pattern) && !declaration.dotDotDotToken
        ? bindingNames(checker, declaration) : undefined;
      const supplied = propertyBoundaries(checker, pattern, names, next);
      const fallback = declaration.initializer ? boundaries(checker, declaration.initializer, next) : [];
      return [...supplied, ...fallback];
    }
    const variable = pattern.parent;
    if (ts.isVariableDeclaration(variable) && variable.initializer && ts.isObjectBindingPattern(declaration.parent)) {
      return propertyBoundaries(checker, variable.initializer, bindingNames(checker, declaration), next);
    }
  }
  return [];
}

function isReference(node: ts.Expression) {
  if (!ts.isIdentifier(node)) return true;
  const parent = node.parent;
  if (ts.isShorthandPropertyAssignment(parent)) return true;
  return !ts.isImportSpecifier(parent) && !ts.isExportSpecifier(parent)
    && !ts.isImportClause(parent) && !ts.isNamespaceImport(parent)
    && !ts.isBindingElement(parent) && !ts.isTypeNode(parent)
    && (!('name' in parent) || parent.name !== node)
    && (!('propertyName' in parent) || parent.propertyName !== node);
}

function isBoundaryUse(node: ts.Expression) {
  const parent = node.parent;
  if ((ts.isCallExpression(parent) || ts.isNewExpression(parent)) && parent.expression === node) return true;
  if (ts.isVariableDeclaration(parent) && parent.initializer === node && immutable(parent)) return true;
  return ts.isParenthesizedExpression(parent) || ts.isAsExpression(parent) || ts.isNonNullExpression(parent)
    || ts.isTypeAssertionExpression(parent) || ts.isSatisfiesExpression(parent)
    || (ts.isConditionalExpression(parent) && parent.condition !== node);
}

function sqlViolation(value: string, adapter: boolean): string | undefined {
  const sql = value.replace(/\/\*[\s\S]*?\*\/|--[^\r\n]*/g, ' ').replace(/"/g, '');
  if (sqlKeyword.test(sql) && chunks.test(sql)) return 'application SQL touches v2.chunks';
  if (!adapter && sqlKeyword.test(sql) && searchSql.test(sql)) return 'application lexical or embedding search';
}

function moduleAllowed(path: string, specifier: string, adapter: boolean, resolved?: string) {
  if (specifier.startsWith('.')) {
    const allowed = (target: string) => target.startsWith('src/')
      && (adapter || !target.startsWith('src/brain/adapters/'))
      && (!/^src\/brain\/broker-native-auth(?:\.[cm]?[jt]s)?$/.test(target) || path === brokerListener);
    return allowed(normalize(join(dirname(path), specifier))) && (resolved === undefined || allowed(resolved));
  }
  return adapter || brokerModules.get(path)?.has(specifier) || applicationPackages.has(specifier) || (specifier === 'node:net' && localSockets.has(path))
    || (specifier === 'node:module' && path === 'src/persistence/postgres.ts')
    || (specifier === 'node:diagnostics_channel' && path === 'src/entry/goal.ts')
    || (specifier === 'node:os' && path === 'src/entry/execution-config.ts');
}

type BrainAnalysis = {
  checker: ts.TypeChecker;
  host: ts.CompilerHost;
  options: ts.CompilerOptions;
  sources: ReadonlyMap<string, ts.SourceFile>;
};

export type BrainModuleReference = {
  from: string;
  line: number;
  modules: readonly { specifier: string; target: string | undefined }[] | undefined;
};

function brainAnalysis(files: ReadonlyMap<string, string>): BrainAnalysis {
  const sources = new Map<string, ts.SourceFile>();
  for (const [path, code] of files) {
    if (path.startsWith('src/') && typescriptPath.test(path)) {
      sources.set(path, ts.createSourceFile(path, code, ts.ScriptTarget.Latest, true));
    }
  }
  const options = {
    noLib: true,
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    allowImportingTsExtensions: true,
    noEmit: true,
  } satisfies ts.CompilerOptions;
  const host = ts.createCompilerHost(options);
  host.getCurrentDirectory = () => '/';
  host.fileExists = name => sources.has(name.replace(/^\//, ''));
  host.readFile = name => sources.get(name.replace(/^\//, ''))?.text;
  host.getSourceFile = name => sources.get(name.replace(/^\//, ''));
  host.directoryExists = name => [...sources.keys()].some(path => path.startsWith(name.replace(/^\//, '') + '/'));
  const program = ts.createProgram([...sources.keys()], options, host);
  return { checker: program.getTypeChecker(), host, options, sources };
}

function moduleExpression(checker: ts.TypeChecker, node: ts.Node): { expression: ts.Expression | undefined } | undefined {
  if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier) {
    return { expression: node.moduleSpecifier };
  }
  if (ts.isExternalModuleReference(node)) return { expression: node.expression };
  if (ts.isImportTypeNode(node)) {
    return { expression: ts.isLiteralTypeNode(node.argument) ? node.argument.literal : undefined };
  }
  if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
    const loader = node.expression.kind === ts.SyntaxKind.ImportKeyword
      || boundaries(checker, node.expression).includes('loader');
    if (loader) return { expression: node.arguments?.[0] };
  }
}

function resolvedModuleTarget(analysis: BrainAnalysis, from: string, specifier: string): string | undefined {
  if (!specifier.startsWith('.')) return;
  const resolved = ts.resolveModuleName(specifier, `/${from}`, analysis.options, analysis.host).resolvedModule?.resolvedFileName;
  return resolved ? normalize(resolved.replace(/^\//, '')) : normalize(join(dirname(from), specifier));
}

function moduleTargets(analysis: BrainAnalysis, from: string, expression: ts.Expression | undefined) {
  const names = expression && alternatives(analysis.checker, expression, 'module');
  return names?.map(specifier => ({ specifier, target: resolvedModuleTarget(analysis, from, specifier) }));
}

function moduleReferences(analysis: BrainAnalysis): BrainModuleReference[] {
  const references: BrainModuleReference[] = [];
  for (const [path, source] of analysis.sources) {
    const visit = (node: ts.Node) => {
      const reference = moduleExpression(analysis.checker, node);
      if (reference) {
        const { line } = source.getLineAndCharacterOfPosition(node.getStart(source));
        references.push({
          from: path,
          line: line + 1,
          modules: moduleTargets(analysis, path, reference.expression),
        });
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
  }
  return references;
}

export function brainModuleReferences(files: ReadonlyMap<string, string>): BrainModuleReference[] {
  return moduleReferences(brainAnalysis(files));
}

export function brainBoundaryViolations(files: ReadonlyMap<string, string>): string[] {
  const failures: string[] = [];
  for (const [path] of files) {
    if (!path.startsWith('src/')) continue;
    if (javascriptPath.test(path)) failures.push(`${path}: handwritten JavaScript`);
  }
  const analysis = brainAnalysis(files);
  const { checker, sources } = analysis;

  for (const [path, source] of sources) {
    const adapter = path === brainAdapterPath;
    const openRouter = openRouterTransport.has(path);
    const report = (node: ts.Node, message: string) => {
      const { line } = source.getLineAndCharacterOfPosition(node.getStart(source));
      failures.push(`${path}:${line + 1}: ${message}`);
    };
    function checkModule(node: ts.Node, specifier: ts.Expression | undefined) {
      const modules = moduleTargets(analysis, path, specifier);
      if (entryRoutesImport(path, node, source) && modules?.length === 1 && modules[0]?.specifier === entryRoutesSpecifier
          && modules[0].target === brainAdapterPath) return;
      if (!modules?.length || modules.some(({ specifier, target }) => !moduleAllowed(path, specifier, adapter, target))) {
        report(node, 'provider SDK, MCP or unapproved module boundary');
      }
    }
    function visit(node: ts.Node) {
      const fetchType = node.parent?.kind === ts.SyntaxKind.TypeQuery;
      const parameter = fetchType ? node.parent.parent : node.parent;
      const openRouterFetch = openRouter && ts.isIdentifier(node) && node.text === 'fetch'
        && ts.isParameter(parameter) && ts.isIdentifier(parameter.name) && parameter.name.text === 'fetcher'
        && ts.isFunctionDeclaration(parameter.parent) && parameter.parent.name?.text === 'openRouterTurn';
      const input = node.parent && ts.isCallExpression(node.parent) && node.parent.expression === node && node.parent.arguments[0];
      const githubFetch = path === 'src/execution/internal/github-publish.ts' && ts.isIdentifier(node) && node.text === 'fetch'
        && input && ts.isBinaryExpression(input) && input.operatorToken.kind === ts.SyntaxKind.PlusToken
        && alternatives(checker, input.left)?.join('') === 'https://api.github.com';
      const fetchDefault = openRouterFetch && parameter.initializer === node;
      const openRouterEndpoint = openRouter && ts.isStringLiteralLike(node)
        && node.text === 'https://openrouter.ai/api/v1/chat/completions';
      const module = moduleExpression(checker, node);
      if (module) checkModule(node, module.expression);
      if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
        const target = boundaries(checker, node.expression);
        const input = node.arguments?.[0];
        if (target.includes('computed')) report(node, 'computed call target cannot be resolved statically');
        if (target.includes('sql') && (!input || !alternatives(checker, input))) {
          // PostgreSQL infrastructure forwards guarded statements and checked-in migrations.
          const forwarding = path === 'src/persistence/postgres.ts'
            && ['client.query(statement, parameters)', 'sql.query(script.sql)'].includes(node.getText(source));
          // Two-phase PostgreSQL commands require a literal GID. This helper validates both
          // the fixed command set and the internal UUID namespace before forming the literal.
          const helper = input && ts.isCallExpression(input) && ts.isIdentifier(input.expression)
            ? resolvedSymbol(checker, checker.getSymbolAtLocation(input.expression))?.valueDeclaration : undefined;
          const prepared = helper && ts.isFunctionDeclaration(helper) && helper.name?.text === 'preparedStatement'
            && helper.getSourceFile() === sources.get('src/brain/dispatch-recovery.ts')
            && ['src/brain/dispatch-recovery.ts', 'src/brain/prepared-dispatch.ts'].includes(path);
          // SET TRANSACTION SNAPSHOT also takes no bind parameter; this helper forms it only from a validated
          // pg_export_snapshot id (#584).
          const snapshot = helper && ts.isFunctionDeclaration(helper) && helper.name?.text === 'snapshotStatement'
            && helper.getSourceFile() === sources.get('src/persistence/postgres.ts') && path === 'src/persistence/postgres.ts';
          if (!forwarding && !prepared && !snapshot) report(node, 'SQL statement cannot be resolved statically');
        }
      }
      if (!adapter && (ts.isIdentifier(node) || ts.isStringLiteralLike(node))
          && ((rawTransport.test(node.text) && !fetchDefault && !githubFetch && !(openRouterFetch && fetchType))
            || searchCode.test(node.text) || (providerLiteral.test(node.text) && !openRouterEndpoint
              && !(ts.isStringLiteral(node) && entryRoutesImport(path, node.parent, source) && node.parent.moduleSpecifier === node)))) {
        report(node, 'direct transport or retrieval implementation outside the Brain adapter');
      }
      if (ts.isExpression(node)) {
        const values = alternatives(checker, node) ?? [];
        if (isReference(node)) {
          const target = boundaries(checker, node);
          if (!adapter && target.includes('transport') && !fetchDefault && !githubFetch) {
            report(node, 'computed or aliased transport outside the Brain adapter');
          }
          if (!adapter && target.includes('globalObject')) {
            const parent = node.parent;
            const member = (ts.isPropertyAccessExpression(parent) || ts.isElementAccessExpression(parent))
              && parent.expression === node;
            if (!member && !isBoundaryUse(node)) report(node, 'unresolved access to the global transport boundary');
            if (ts.isVariableDeclaration(parent) && ts.isObjectBindingPattern(parent.name)) {
              for (const element of parent.name.elements) {
                const names = bindingNames(checker, element);
                if (element.dotDotDotToken || !names?.length || names.some(name => rawTransport.test(name))) {
                  report(element, 'unresolved or forbidden global transport binding');
                }
              }
            }
          }
          const guarded = target.includes('loader') || target.includes('loaderFactory') || target.includes('sql');
          // A wrapper can call a sink with a static argument. Passing the sink as a value
          // to an untracked consumer would skip that check.
          if (guarded && !isBoundaryUse(node)) report(node, 'boundary reference escapes static checking');
        }
        const violations = new Set(values.map(value => sqlViolation(value, adapter)));
        for (const message of violations) if (message) report(node, message);
      }
      ts.forEachChild(node, visit);
    }
    visit(source);
  }
  return failures;
}

function appFiles(root: string, dir = 'src'): [string, string][] {
  return readdirSync(join(root, dir), { withFileTypes: true }).flatMap(entry => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return appFiles(root, path);
    if (entry.isSymbolicLink()) throw new Error(`Cannot inspect application symlink: ${path}`);
    return typescriptPath.test(path) || javascriptPath.test(path) ? [[path, readFileSync(join(root, path), 'utf8')]] : [];
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runCheck(() => {
    const failures = brainBoundaryViolations(new Map(appFiles(repoRoot())));
    if (failures.length) throw new Error(failures.join('\n'));
  });
}
