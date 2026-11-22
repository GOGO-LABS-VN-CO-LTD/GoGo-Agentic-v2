import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { test } from 'node:test';
import { commandOperation } from '../../src/contracts/policy.ts';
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
const UNWIRED = ['agent.use', 'connector.read', 'cli.read', 'repository.read', 'model.dispatch', 'handoff.send', 'handoff.accept',
  'handoff.reassign', 'handoff.complete', 'objection.close'] as const;
const GATE_CALLS = ['ingressRequest(', 'adminRequest(', '.authorize(', 'authorizeIn(', 'checkIn('] as const;
// Gate call sites in src/ at the pinned base, per file and pattern. Re-pinning requires the class (a) case in the same change.
const PINNED_GATE_CALLS: Readonly<Record<string, Readonly<Partial<Record<typeof GATE_CALLS[number], number>>>>> = {
  'brain/call.ts': { '.authorize(': 1 },
  'context/collection.ts': { 'ingressRequest(': 1, 'authorizeIn(': 1 },
  'execution/index.ts': { '.authorize(': 1 },
  'persistence/brain.ts': { 'ingressRequest(': 2, '.authorize(': 2 },
  'persistence/commands.ts': { 'ingressRequest(': 1, 'authorizeIn(': 1 },
  'persistence/effects.ts': { 'ingressRequest(': 2, 'authorizeIn(': 2, 'checkIn(': 5 },
  'persistence/policy.ts': { 'adminRequest(': 5, 'authorizeIn(': 4, 'checkIn(': 1 },
  'planning/review-ingress.ts': { 'ingressRequest(': 3, '.authorize(': 2, 'authorizeIn(': 1 },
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

// The registry itself (src/contracts/policy.ts) defines the telegram rows from a template; a type-level template (`Extract<OperationId,
// ...>`) builds no ID. Outside the registry the only runtime template is the telegram dispatch (statement at review-ingress.ts:372-373).
void test('I-GATE-1 class (b): operation IDs are built from a template only at the telegram dispatch', () => {
  const built = sources.filter(path => relative('src', path) !== join('contracts', 'policy.ts'))
    .flatMap(path => read(path).split('\n').map((line, index) => ({ path, line, index })))
    .filter(({ line }) => /`[a-z_]+\.[a-z_.-]*\$\{/.test(line) && !line.includes('Extract<OperationId'))
    .map(({ path, index }) => `${relative('src', path)}:${index + 1}`);
  assert.deepEqual(built, ['planning/review-ingress.ts:372'],
    'a new template-built operation ID could name an unwired operation: move it to class (a)');
});
