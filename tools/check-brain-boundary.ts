import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, normalize } from 'node:path';
import { pathToFileURL } from 'node:url';
import ts from 'typescript';
import { javascriptPath, repoRoot, runCheck, typescriptPath } from './inputs.ts';

const adapterPath = /^src\/brain\/adapters\/.+\.(?:ts|tsx|mts|cts)$/;
const applicationPackages = new Set([
  'zod', 'pg', '@grpc/grpc-js', '@langchain/langgraph', '@langchain/core/messages',
  '@temporalio/activity', '@temporalio/client', '@temporalio/worker', '@temporalio/workflow',
  'node:child_process', 'node:crypto', 'node:dns/promises', 'node:events', 'node:fs', 'node:fs/promises',
  'node:path', 'node:sqlite', 'node:timers/promises', 'node:url',
]);
const localSockets = new Set(['src/launcher/container-entry.ts', 'src/launcher/egress.ts']);
const rawTransport = /^(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)$/;
const providerLiteral = /\b(?:cognee|brain-net)\b|https?:\/\/(?:[\w-]+\.)*(?:openrouter\.ai|openai\.com|anthropic\.com|cohere\.ai|pinecone\.io)\b/i;
const sqlKeyword = /\b(?:select|with|insert|update|delete|merge|truncate|alter|create|drop|copy|join|from|lock|table)\b/i;
const chunks = /\bv2\s*\.\s*chunks\b|\b(?:from|join|into|update|table|copy|truncate)\s+(?:only\s+)?chunks\b/i;
const searchSql = /(?:@@|<=>|<->|<#>|<\+>|<~>|<%>)|\b(?:tsvector|tsquery|\w+_tsquery|to_tsvector|ts_rank(?:_cd)?|setweight|cosine_distance|l2_distance|inner_product|similarity|word_similarity|hnsw|ivfflat)\b/i;
const searchCode = /^(?:cosineSimilarity|dotProduct|euclideanDistance|bm25|vectorSearch|lexicalSearch|embeddingSearch)$/i;

function alternatives(checker: ts.TypeChecker, expression: ts.Expression, depth = 0): string[] | undefined {
  if (depth > 20) return;
  const next = (item: ts.Expression) => alternatives(checker, item, depth + 1);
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
    if (declaration && ts.isVariableDeclaration(declaration) && ts.isVariableDeclarationList(declaration.parent)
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

function sqlViolation(value: string, adapter: boolean): string | undefined {
  const sql = value.replace(/\/\*[\s\S]*?\*\/|--[^\r\n]*/g, ' ').replace(/"/g, '');
  if (sqlKeyword.test(sql) && chunks.test(sql)) return 'application SQL touches v2.chunks';
  if (!adapter && sqlKeyword.test(sql) && searchSql.test(sql)) return 'application lexical or embedding search';
}

function moduleAllowed(path: string, specifier: string, adapter: boolean) {
  if (specifier.startsWith('.')) {
    const target = normalize(join(dirname(path), specifier));
    return target.startsWith('src/') && (adapter || !target.startsWith('src/brain/adapters/'));
  }
  return adapter || applicationPackages.has(specifier) || (specifier === 'node:net' && localSockets.has(path))
    || (specifier === 'node:module' && path === 'src/persistence/postgres.ts');
}

export function brainBoundaryViolations(files: ReadonlyMap<string, string>): string[] {
  const failures: string[] = [];
  const sources = new Map<string, ts.SourceFile>();
  for (const [path, code] of files) {
    if (!path.startsWith('src/')) continue;
    if (javascriptPath.test(path)) failures.push(`${path}: handwritten JavaScript`);
    if (typescriptPath.test(path)) sources.set(path, ts.createSourceFile(path, code, ts.ScriptTarget.Latest, true));
  }
  const options = { noLib: true, module: ts.ModuleKind.NodeNext, allowImportingTsExtensions: true, noEmit: true };
  const host = ts.createCompilerHost(options);
  host.getCurrentDirectory = () => '/';
  host.fileExists = name => sources.has(name.replace(/^\//, ''));
  host.readFile = name => sources.get(name.replace(/^\//, ''))?.text;
  host.getSourceFile = name => sources.get(name.replace(/^\//, ''));
  host.directoryExists = name => [...sources.keys()].some(path => path.startsWith(name.replace(/^\//, '') + '/'));
  const program = ts.createProgram([...sources.keys()], options, host);
  const checker = program.getTypeChecker();

  for (const [path, source] of sources) {
    const adapter = adapterPath.test(path);
    const report = (node: ts.Node, message: string) => {
      const { line } = source.getLineAndCharacterOfPosition(node.getStart(source));
      failures.push(`${path}:${line + 1}: ${message}`);
    };
    function checkModule(node: ts.Node, specifier: ts.Expression | undefined) {
      const names = specifier && alternatives(checker, specifier);
      if (!names?.length || names.some(name => !moduleAllowed(path, name, adapter))) {
        report(node, 'provider SDK, MCP or unapproved module boundary');
      }
    }
    function visit(node: ts.Node) {
      if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier) {
        checkModule(node, node.moduleSpecifier);
      }
      if (ts.isExternalModuleReference(node)) checkModule(node, node.expression);
      if (ts.isCallExpression(node)) {
        const expr = node.expression;
        if (expr.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(expr) && /^(?:require|requirePackage)$/.test(expr.text))) {
          checkModule(node, node.arguments[0]);
        }
        const method = ts.isPropertyAccessExpression(expr) ? expr.name.text
          : ts.isElementAccessExpression(expr) ? alternatives(checker, expr.argumentExpression)?.[0] : undefined;
        const input = node.arguments[0];
        if (!adapter && method === 'query' && input && !alternatives(checker, input)) {
          // PostgreSQL infrastructure forwards already guarded statements and checked-in migrations.
          const forwarding = path === 'src/persistence/postgres.ts'
            && ['client.query(statement, parameters)', 'sql.query(script.sql)'].includes(node.getText(source));
          if (!forwarding) report(node, 'SQL statement cannot be resolved statically');
        }
      }
      if (!adapter && (ts.isIdentifier(node) || ts.isStringLiteralLike(node))
          && (rawTransport.test(node.text) || searchCode.test(node.text) || providerLiteral.test(node.text))) {
        report(node, 'direct transport or retrieval implementation outside the Brain adapter');
      }
      if (ts.isExpression(node)) {
        const values = alternatives(checker, node) ?? [];
        if (!adapter && ts.isElementAccessExpression(node)
            && alternatives(checker, node.argumentExpression)?.some(value => rawTransport.test(value))) {
          report(node, 'computed direct transport outside the Brain adapter');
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
