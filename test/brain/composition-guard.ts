import ts from 'typescript';

const ROOT = 'src/reasoning/root.ts';
const REASONING = 'src/reasoning/activity.ts';
const BRAIN = 'src/brain/activity.ts';

// The production composition rule, checked with the TypeScript type checker over an in-memory program of `files`
// (so mutants can be checked without touching disk). Names are never trusted: every identifier is resolved to its
// symbol, through import aliases and namespace imports.
// - createReasoningActivity (the declaration in src/reasoning/activity.ts) is referenced in value position exactly
//   once outside its own module, as the callee of one call in src/reasoning/root.ts. Type queries are allowed.
// - That call passes an object literal whose last property is `brain`, and `brain` resolves to a createBrainTurns(...)
//   call (the declaration in src/brain/activity.ts), a const bound to one, or a call to a src function declaration
//   whose every return is one.
// - A namespace import of src/reasoning/activity.ts may only be used as `ns.member`; a dynamic import of it is refused.
export function compositionViolations(files: ReadonlyMap<string, string>): { calls: number; violations: string[] } {
  const virtual = (path: string) => '/' + path;
  const sources = new Map([...files].map(([path, code]) => [virtual(path),
    ts.createSourceFile(virtual(path), code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)]));
  const options: ts.CompilerOptions = { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext, allowImportingTsExtensions: true, noEmit: true, noLib: true,
    types: [], strict: true };
  const host: ts.CompilerHost = {
    getSourceFile: name => sources.get(name),
    getDefaultLibFileName: () => '/lib.d.ts',
    writeFile: () => undefined,
    getCurrentDirectory: () => '/',
    getCanonicalFileName: name => name,
    useCaseSensitiveFileNames: () => true,
    getNewLine: () => '\n',
    fileExists: name => sources.has(name),
    readFile: name => sources.get(name)?.text,
    directoryExists: name => [...sources.keys()].some(key => key.startsWith(name.endsWith('/') ? name : name + '/')),
    getDirectories: () => [],
  };
  const program = ts.createProgram([...sources.keys()], options, host);
  const checker = program.getTypeChecker();
  const violations: string[] = [];
  const at = (node: ts.Node, message: string) => {
    const source = node.getSourceFile();
    const { line } = source.getLineAndCharacterOfPosition(node.getStart(source));
    violations.push(`${source.fileName.slice(1)}:${line + 1}: ${message}`);
  };
  const resolve = (symbol: ts.Symbol | undefined) => symbol && symbol.flags & ts.SymbolFlags.Alias
    ? checker.getAliasedSymbol(symbol) : symbol;
  const declaration = (path: string, name: string) => program.getSourceFile(virtual(path))?.statements
    .find((node): node is ts.FunctionDeclaration => ts.isFunctionDeclaration(node) && node.name?.text === name && !!node.body);
  const declared = (path: string, name: string) => {
    const statement = declaration(path, name);
    return statement?.name && checker.getSymbolAtLocation(statement.name);
  };
  // Compare local and export symbols of one declaration as the same function.
  const canonical = (symbol: ts.Symbol | undefined) => symbol && checker.getExportSymbolOfSymbol(resolve(symbol) ?? symbol);
  const same = (symbol: ts.Symbol | undefined, target: ts.Symbol) => !!symbol && canonical(symbol) === canonical(target);
  const reasoningName = declaration(REASONING, 'createReasoningActivity')?.name;
  const reasoning = declared(REASONING, 'createReasoningActivity');
  const brainTurnsFactory = declared(BRAIN, 'createBrainTurns');
  if (!reasoning || !brainTurnsFactory) {
    return { calls: 0, violations: ['createReasoningActivity or createBrainTurns declaration not found'] };
  }
  const factory: ts.Symbol = brainTurnsFactory;
  const exportsFactory = (module: ts.Symbol | undefined) => !!module && !!(module.flags & ts.SymbolFlags.Module)
    && checker.getExportsOfModule(module).some(member => same(member, reasoning));
  const valueSymbol = (node: ts.Identifier) => ts.isShorthandPropertyAssignment(node.parent)
    ? checker.getShorthandAssignmentValueSymbol(node.parent) : checker.getSymbolAtLocation(node);

  const unwrap = (expression: ts.Expression): ts.Expression => ts.isParenthesizedExpression(expression)
    || ts.isAsExpression(expression) || ts.isSatisfiesExpression(expression) || ts.isNonNullExpression(expression)
    ? unwrap(expression.expression) : expression;
  const calleeSymbol = (call: ts.CallExpression) => {
    const callee = unwrap(call.expression);
    if (ts.isIdentifier(callee)) return resolve(checker.getSymbolAtLocation(callee));
    if (ts.isPropertyAccessExpression(callee)) return resolve(checker.getSymbolAtLocation(callee.name));
    return undefined;
  };
  function brainTurns(expression: ts.Expression, seen: ReadonlySet<ts.Symbol>): boolean {
    const value = unwrap(expression);
    if (ts.isIdentifier(value)) {
      const symbol = resolve(checker.getSymbolAtLocation(value));
      const declaration = symbol?.valueDeclaration;
      if (!symbol || seen.has(symbol) || !declaration || !ts.isVariableDeclaration(declaration) || !declaration.initializer
          || !ts.isIdentifier(declaration.name) || !ts.isVariableDeclarationList(declaration.parent)
          || !(declaration.parent.flags & ts.NodeFlags.Const)) return false;
      return brainTurns(declaration.initializer, new Set([...seen, symbol]));
    }
    if (!ts.isCallExpression(value)) return false;
    const symbol = calleeSymbol(value);
    if (!symbol) return false;
    if (same(symbol, factory)) return true;
    const declaration = symbol.valueDeclaration;
    if (seen.has(symbol) || !declaration || !ts.isFunctionDeclaration(declaration) || !declaration.body
        || !sources.has(declaration.getSourceFile().fileName)) return false;
    const returns: ts.Expression[] = [];
    let bare = false;
    const visit = (node: ts.Node) => {
      if (ts.isFunctionLike(node) && node !== declaration) return;
      if (ts.isReturnStatement(node)) {
        if (node.expression) returns.push(node.expression);
        else bare = true;
      }
      ts.forEachChild(node, visit);
    };
    visit(declaration.body);
    return !bare && returns.length > 0 && returns.every(item => brainTurns(item, new Set([...seen, symbol])));
  }
  function checkCall(call: ts.CallExpression) {
    const argument = call.arguments.length === 1 ? call.arguments[0] : undefined;
    const properties = argument && ts.isObjectLiteralExpression(argument) ? argument.properties : undefined;
    const last = properties?.[properties.length - 1];
    const named = (property: ts.ObjectLiteralElementLike) => !!property.name && ts.isIdentifier(property.name)
      && property.name.text === 'brain';
    let valid = false;
    if (last && named(last)) {
      if (ts.isShorthandPropertyAssignment(last)) {
        // Resolve the shorthand to the binding it reads, not to whatever `brain` a name lookup would find first.
        const symbol = resolve(checker.getShorthandAssignmentValueSymbol(last));
        const declaration = symbol?.valueDeclaration;
        valid = !!symbol && !!declaration && ts.isVariableDeclaration(declaration) && !!declaration.initializer
          && ts.isVariableDeclarationList(declaration.parent) && !!(declaration.parent.flags & ts.NodeFlags.Const)
          && brainTurns(declaration.initializer, new Set([symbol]));
      } else if (ts.isPropertyAssignment(last)) valid = brainTurns(last.initializer, new Set());
    }
    if (!properties || !valid || properties.filter(named).length !== 1) {
      at(call, 'createReasoningActivity must pass brain = createBrainTurns(...) last');
    }
  }

  let calls = 0;
  for (const source of program.getSourceFiles()) {
    if (!sources.has(source.fileName)) continue;
    const visit = (node: ts.Node) => {
      if (ts.isTypeNode(node) && !ts.isExpressionWithTypeArguments(node)) return; // type positions cannot invoke
      if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        // A specifier must be a string literal or a const bound to one; anything else could name the reasoning module.
        const [argument] = node.arguments;
        const declaration = argument && ts.isIdentifier(argument)
          ? resolve(checker.getSymbolAtLocation(argument))?.valueDeclaration : undefined;
        const specifier = declaration && ts.isVariableDeclaration(declaration) && ts.isVariableDeclarationList(declaration.parent)
          && declaration.parent.flags & ts.NodeFlags.Const ? declaration.initializer : argument;
        const text = specifier && ts.isStringLiteralLike(specifier) ? specifier.text : undefined;
        const target = text === undefined ? undefined
          : ts.resolveModuleName(text, source.fileName, options, host).resolvedModule?.resolvedFileName ?? text;
        const module = target && program.getSourceFile(target);
        if (!target || (module && exportsFactory(checker.getSymbolAtLocation(module)))) at(node, 'dynamic import of the reasoning Activity module');
      }
      if (ts.isNamespaceImport(node)) {
        const symbol = checker.getSymbolAtLocation(node.name);
        if (exportsFactory(resolve(symbol))) {
          const useOf = (child: ts.Node): void => {
            if (ts.isIdentifier(child) && child !== node.name && valueSymbol(child) === symbol
                && !(ts.isPropertyAccessExpression(child.parent) && child.parent.expression === child)
                && !ts.isQualifiedName(child.parent)) {
              at(child, 'namespace import of the reasoning Activity module used other than as ns.member');
            }
            ts.forEachChild(child, useOf);
          };
          useOf(source);
        }
      }
      // Only the declaration's own name is exempt: a wrapper inside src/reasoning/activity.ts is a call site too.
      if (ts.isIdentifier(node) && node !== reasoningName && same(valueSymbol(node), reasoning)
          && !ts.isImportSpecifier(node.parent) && !ts.isExportSpecifier(node.parent) && !ts.isImportClause(node.parent)) {
        const reference = ts.isPropertyAccessExpression(node.parent) && node.parent.name === node ? node.parent : node;
        let outer: ts.Node = reference;
        while (ts.isParenthesizedExpression(outer.parent) || ts.isAsExpression(outer.parent)
          || ts.isSatisfiesExpression(outer.parent) || ts.isNonNullExpression(outer.parent)) outer = outer.parent;
        const call = outer.parent;
        if (ts.isCallExpression(call) && call.expression === outer) {
          calls++;
          if (source.fileName !== virtual(ROOT)) at(call, 'createReasoningActivity is called only from the production root');
          checkCall(call);
        } else {
          at(node, 'createReasoningActivity may only be called, never passed or stored');
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
  }
  if (calls !== 1) violations.push(`expected exactly one createReasoningActivity call, in ${ROOT}; found ${calls}`);
  return { calls, violations };
}
