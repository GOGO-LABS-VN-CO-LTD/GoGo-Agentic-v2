import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { test } from 'node:test';
import ts from 'typescript';
import { OPERATION_REGISTRY, commandOperation } from '../../src/contracts/policy.ts';
import { CommandSchema } from '../../src/persistence/commands.ts';

const root = join(import.meta.dirname, '..', '..');
const files = (dir: string): string[] => readdirSync(join(root, dir)).flatMap(name => {
  const path = join(dir, name);
  return statSync(join(root, path)).isDirectory() ? files(path) : path.endsWith('.ts') ? [path] : [];
});
const read = (path: string) => readFileSync(join(root, path), 'utf8');
const sources = files('src');
// I-GATE-1 registry coverage is executed against PostgreSQL in test/integration/s5-policy.ts (G4S5-F-01): no title list here.

// SA decision (S4a confirm review): workflow_block is an internal GoalOrder command with no registry operation.
void test('I-GATE-1 workflow_block is unreachable from the public command schema and only GoalOrder records it', () => {
  const block = { kind: 'workflow_block', block: { id: '00000000-0000-4000-8000-000000000016', reason: 'GOAL_WORKFLOW_CANCELLED' },
    path: { scope: { version: 1, kind: 'organization', organizationId: 'o', workspaceId: 'w', productId: 'p' }, goalId: 'g' },
    commandId: 'c', eventId: 'e', correlationId: 'c', expectedRevision: 1 };
  assert.equal(CommandSchema.safeParse(block).success, false);
  assert.equal(commandOperation(block), undefined);
  const callers = sources.flatMap(path => read(path).split('\n').map((line, index) => ({ path, line, index }))
    .filter(({ line }) => line.includes('recordWorkflowBlock(')));
  assert.deepEqual(callers.map(({ path }) => relative('src', path)).sort(),
    ['persistence/commands.ts', 'temporal/store.ts', 'temporal/store.ts']);
  const store = read(join('src', 'temporal', 'store.ts'));
  const order = store.indexOf('export class GoalOrder');
  const end = store.indexOf('\nexport ', order + 1);
  assert.ok(order >= 0);
  for (const { path, index } of callers.filter(({ path }) => path.endsWith('store.ts'))) {
    const offset = read(path).split('\n').slice(0, index).join('\n').length;
    assert.ok(offset > order && (end < 0 || offset < end), `recordWorkflowBlock called outside GoalOrder at ${path}:${index + 1}`);
  }
});

// G4S5-F-01 class (b), SA disposition (fable-g4s5-f01-dispositions.md, owners per design Revision 3.8): these registry rows
// have no production caller. test/integration/s5-policy.ts proves each is denied by PolicyGate on PostgreSQL; this guard fails
// as soon as source could call one, so the row moves to class (a) with an executed allow and deny in the same change.
const UNWIRED = ['cli.read', 'repository.read', 'model.dispatch', 'handoff.send', 'handoff.accept',
  'handoff.reassign', 'handoff.complete', 'objection.close'] as const;
const GATE_CALLS = ['ingressRequest(', 'adminRequest(', '.authorize(', 'authorizeIn(', 'checkIn('] as const;
// Gate call sites in src/ at the pinned base, per file and pattern. Re-pinning requires the class (a) case in the same change.
const PINNED_GATE_CALLS: Readonly<Record<string, Readonly<Partial<Record<typeof GATE_CALLS[number], number>>>>> = {
  // G4 S6a-1: evidence.read (class (a)); allow and deny executed in test/integration/s6a1-brain.ts.
  'brain/authority.ts': { 'ingressRequest(': 1, '.authorize(': 1 },
  'brain/call.ts': { '.authorize(': 1 },
  'context/collection.ts': { 'ingressRequest(': 2, 'authorizeIn(': 2 },
  'execution/adapter.ts': { 'checkIn(': 1, '.authorize(': 1 },
  // #411 records Builder usage allows and rechecks the grant on replay.
  'execution/internal/builder-usage.ts': { 'authorizeIn(': 1, 'checkIn(': 1 },
  'persistence/brain.ts': { 'ingressRequest(': 2, '.authorize(': 2 },
  'persistence/commands.ts': { 'ingressRequest(': 1, 'authorizeIn(': 1 },
  // #331 exercises the fresh-goal pre-plan start in the Temporal G5 caller lane.
  'persistence/effects.ts': { 'ingressRequest(': 3, 'authorizeIn(': 3, 'checkIn(': 5 },
  'persistence/policy.ts': { 'adminRequest(': 5, 'authorizeIn(': 4, 'checkIn(': 1 },
  'persistence/run-checkpoint.ts': { 'ingressRequest(': 1, 'checkIn(': 1 },
  'persistence/trace-readback.ts': { 'ingressRequest(': 1, '.authorize(': 1 },
  // #354 exercises the command-bound receipt and the stale-route rollback in PostgreSQL C.
  // #355 rechecks goal.read for queued cards; telegram-host covers the allow and revoked grant.
  // #356 opens the Request changes prompt under its own command-bound decision; telegram-long-poll covers allow and deny.
  'planning/review-ingress.ts': { 'ingressRequest(': 6, '.authorize(': 2, 'authorizeIn(': 4 },
  'temporal/ingress.ts': { 'ingressRequest(': 3, '.authorize(': 3 },
};
const occurrences = (text: string, needle: string) => text.split(needle).length - 1;

void test('I-GATE-1 class (b): the gate call sites in src/ match the pinned list', () => {
  const observed: Record<string, Partial<Record<typeof GATE_CALLS[number], number>>> = {};
  for (const path of sources) {
    const text = read(path);
    const counts: Partial<Record<typeof GATE_CALLS[number], number>> = {};
    for (const call of GATE_CALLS) if (occurrences(text, call)) counts[call] = occurrences(text, call);
    if (Object.keys(counts).length) observed[relative('src', path)] = counts;
  }
  assert.deepEqual(observed, PINNED_GATE_CALLS,
    `gate call sites changed: if this adds a caller for ${UNWIRED.join(', ')}, move that operation to class (a)`);
});

void test('I-GATE-1 class (b): no source outside the registry names an unwired operation', () => {
  const named = sources.filter(path => relative('src', path) !== join('contracts', 'policy.ts')).flatMap(path => {
    const text = read(path);
    return [...UNWIRED.filter(operation => [`'${operation}'`, `"${operation}"`, `\`${operation}\``].some(quoted => text.includes(quoted))),
      ...["'handoff.", '"handoff.', '`handoff.'].filter(prefix => text.includes(prefix))].map(operation => `${relative('src', path)}: ${operation}`);
  });
  assert.deepEqual(named, [], `move ${named.join('; ')} to class (a)`);
});

// G4S5-F-13: an operation ID can be built at run time without any fixed prefix (`${family}.read`), so the guard reads every
// runtime template literal and string concatenation in src/ (a type-level template is a different node and builds no ID) and
// keeps those whose static parts fit a registry operation ID. The registry file defines the telegram rows and is excluded.
// Pinned, reviewed list: the telegram dispatch is the only one passed as an operation;
// the other three build a review callback token and a container name, never an operation.
const BUILT_IDS = [
  'launcher/docker.ts: `${z.string().regex(/^[a-z][a-z0-9-]{2,40}$/).parse(this.config.egressPrefix)}-${provider}`',
  'persistence/commands.ts: `${ticket.reviewId}.${command.token}`',
  'planning/review-ingress.ts: `${ticket.reviewId}.${button.token}`',
  'planning/review-ingress.ts:794: `telegram.command.${update.command.slice(1)}`',
];
const TELEGRAM_DISPATCH = '`telegram.command.${update.command.slice(1)}`';
const REGISTERED = OPERATION_REGISTRY.map(row => row.operationId);
const literal = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
// null = a part only known at run time.
const fits = (parts: readonly (string | null)[], operation: string) =>
  new RegExp(`^${parts.map(part => part === null ? '[^]*' : literal(part)).join('')}$`).test(operation);
const isPlus = (node: ts.Node): node is ts.BinaryExpression =>
  ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken;
const concatenated = (node: ts.Expression): (string | null)[] => isPlus(node) ? [...concatenated(node.left), ...concatenated(node.right)]
  : ts.isParenthesizedExpression(node) ? concatenated(node.expression) : ts.isStringLiteralLike(node) ? [node.text] : [null];
function builtOperationIds(path: string, text: string) {
  const file = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const found: { expression: string; line: number; unwired: string[] }[] = [];
  const visit = (node: ts.Node) => {
    const parts = ts.isTemplateExpression(node)
      ? [node.head.text, ...node.templateSpans.flatMap(span => [null, span.literal.text])]
      : isPlus(node) && !isPlus(node.parent) && concatenated(node).some(part => part !== null) ? concatenated(node) : undefined;
    if (parts && REGISTERED.some(operation => fits(parts, operation))) {
      found.push({ expression: node.getText(file).replace(/\s+/g, ' '), line: file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1,
        unwired: UNWIRED.filter(operation => fits(parts, operation)) });
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return found;
}

void test('I-GATE-1 class (b): no run-time expression outside the pinned list can build an operation ID', () => {
  const built = sources.filter(path => relative('src', path) !== join('contracts', 'policy.ts')).flatMap(path =>
    builtOperationIds(path, read(path)).map(({ expression, line, unwired }) => ({ unwired,
      site: `${relative('src', path)}${expression === TELEGRAM_DISPATCH ? `:${line}` : ''}: ${expression}` })));
  const added = built.filter(({ site }) => !BUILT_IDS.includes(site));
  assert.deepEqual(added, [], `a new expression can build an operation ID${added.some(({ unwired }) => unwired.length)
    ? ` (unwired: ${[...new Set(added.flatMap(({ unwired }) => unwired))].join(', ')}): move it to class (a)` : ''}`);
  assert.deepEqual(built.map(({ site }) => site).sort(), BUILT_IDS, 'the pinned list of ID-building expressions changed');
  // The only pinned expression used as an operation cannot build an unwired one.
  assert.deepEqual(built.filter(({ site }) => site.includes(TELEGRAM_DISPATCH)).flatMap(({ unwired }) => unwired), []);
});

// The guard itself: a dynamic prefix, a dynamic suffix and a concatenation are all read as able to build an unwired operation.
void test('I-GATE-1 class (b): the guard reads templates and concatenations without a fixed prefix', () => {
  const unwired = (source: string) => builtOperationIds('probe.ts', source).flatMap(found => found.unwired);
  assert.deepEqual(unwired('const family = "cli"; export const operation = `${family}.read`;'), ['cli.read', 'repository.read']);
  assert.deepEqual(unwired('const verb = "send"; export const operation = `handoff.${verb}`;'),
    ['handoff.send', 'handoff.accept', 'handoff.reassign', 'handoff.complete']);
  assert.deepEqual(unwired('const family = "cli"; export const operation = family + ".read";'), ['cli.read', 'repository.read']);
  assert.deepEqual(unwired('const name = "x"; export const operation = `telegram.command.${name}`;'), []);
  assert.deepEqual(builtOperationIds('probe.ts', 'export type Operation = `${"cli" | "connector"}.read`; export const text = `failed: ${1}`;'), []);
});
