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
