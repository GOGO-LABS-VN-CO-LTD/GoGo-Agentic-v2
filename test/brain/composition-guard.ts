import ts from 'typescript';

// Every createReasoningActivity call in application code must pass `brain` as the last property, and its value must be
// a createBrainTurns(...) call, a const bound to one, or a call to a src function whose every return is one.
export function compositionViolations(files: ReadonlyMap<string, string>): { calls: number; violations: string[] } {
  const parsed = new Map([...files].map(([path, code]) => [path, ts.createSourceFile(path, code, ts.ScriptTarget.Latest, true)]));
  const functions = new Map<string, ts.FunctionDeclaration>();
  for (const source of parsed.values()) {
    for (const statement of source.statements) {
      if (ts.isFunctionDeclaration(statement) && statement.name && statement.body) functions.set(statement.name.text, statement);
    }
  }
  function constInitializer(source: ts.SourceFile, name: string): ts.Expression | undefined {
    let found: ts.Expression | undefined;
    const visit = (node: ts.Node) => {
      if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.name.text === name && node.initializer
          && ts.isVariableDeclarationList(node.parent) && node.parent.flags & ts.NodeFlags.Const) found = node.initializer;
      ts.forEachChild(node, visit);
    };
    visit(source);
    return found;
  }
  function brainTurns(source: ts.SourceFile, expression: ts.Expression, seen: Set<string>): boolean {
    if (ts.isParenthesizedExpression(expression) || ts.isAsExpression(expression) || ts.isSatisfiesExpression(expression)) {
      return brainTurns(source, expression.expression, seen);
    }
    if (ts.isIdentifier(expression)) {
      const value = constInitializer(source, expression.text);
      return !!value && !seen.has('const:' + expression.text) && brainTurns(source, value, new Set([...seen, 'const:' + expression.text]));
    }
    if (!ts.isCallExpression(expression) || !ts.isIdentifier(expression.expression)) return false;
    const name = expression.expression.text;
    if (name === 'createBrainTurns') return true;
    const declaration = functions.get(name);
    if (!declaration?.body || seen.has('fn:' + name)) return false;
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
    const owner = declaration.getSourceFile();
    return !bare && returns.length > 0 && returns.every(value => brainTurns(owner, value, new Set([...seen, 'fn:' + name])));
  }
  let calls = 0;
  const violations: string[] = [];
  for (const [path, source] of parsed) {
    const visit = (node: ts.Node) => {
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'createReasoningActivity') {
        calls++;
        const argument = node.arguments[0];
        const properties = argument && ts.isObjectLiteralExpression(argument) ? argument.properties : undefined;
        const last = properties?.[properties.length - 1];
        const named = (property: ts.ObjectLiteralElementLike) => property.name && ts.isIdentifier(property.name)
          && property.name.text === 'brain';
        const value = last && named(last) ? ts.isShorthandPropertyAssignment(last) ? last.name
          : ts.isPropertyAssignment(last) ? last.initializer : undefined : undefined;
        if (!properties || !value || properties.filter(named).length !== 1 || !brainTurns(source, value, new Set())) {
          const { line } = source.getLineAndCharacterOfPosition(node.getStart(source));
          violations.push(`${path}:${line + 1}: createReasoningActivity must pass brain = createBrainTurns(...) last`);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
  }
  return { calls, violations };
}
