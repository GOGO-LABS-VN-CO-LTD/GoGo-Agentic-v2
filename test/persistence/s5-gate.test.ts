import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { test } from 'node:test';
import { commandOperation, OPERATION_REGISTRY } from '../../src/contracts/policy.ts';
import type { OperationId } from '../../src/contracts/policy.ts';
import { CommandSchema } from '../../src/persistence/commands.ts';

const root = join(import.meta.dirname, '..', '..');
const files = (dir: string): string[] => readdirSync(join(root, dir)).flatMap(name => {
  const path = join(dir, name);
  return statSync(join(root, path)).isDirectory() ? files(path) : path.endsWith('.ts') ? [path] : [];
});
const read = (path: string) => readFileSync(join(root, path), 'utf8');
const sources = files('src');
const integrationText = files(join('test', 'integration')).map(read).join('\n');
const unitText = files(join('test', 'persistence')).map(read).join('\n');

// I-GATE-1 registry coverage (design 5.2). Partial by construction: each operation names the existing tests that drive it
// through its production entry point, or states that it has none. This test does not prove that every cited test asserts an
// allow and a deny receipt for that operation; it pins which operations have entry-point evidence and where it runs.
// - pg: the cited tests run against PostgreSQL (test/integration);  unit: only a SQL-harness unit test (test/persistence);
// - 'open': wired, but no entry-point case yet (plan.answer is fail-closed, G4S4A-F-04, so it has no allow path);
// - 'unwired': no production code outside the registry can request it (asserted below), so there is no entry point yet.
// 'open' and 'unwired' are SA open points, not dispositions; the lists can only change by editing this table.
type Evidence = { readonly pg: readonly string[] } | { readonly unit: readonly string[] } | 'unwired' | 'open';
const ENTRY_POINT_EVIDENCE: Readonly<Record<OperationId, Evidence>> = {
  'goal.create': { pg: ['I-GATE-1 entry points write exactly one linked receipt', 'S4a R-B-POS-1 Product B commits and replays'] },
  'goal.read': { pg: ['I-B-1 Product B gets cross_scope_resource'] },
  'goal.redrive': { pg: ['S4a R-B-POS-1 Product B commits and replays'] },
  'goal.control.owner': { pg: ['I-ESC-1 signing, consuming and role narrowing', 'G4S4A-F-09 PostgreSQL R-ROLE-1'] },
  'goal.control.worker': 'open',
  'goal.control.handoff_answer': { pg: ['G4S4A-F-09 PostgreSQL R-ROLE-1'] },
  'plan.publish': 'open',
  'plan.decide': { pg: ['S4a R-APR-1/R-APR-2 Owner Telegram signature and current worker admission'] },
  'plan.decide.reject': 'open',
  'plan.decide.answer': 'open',
  'plan.admit': { pg: ['S4a R-APR-1/R-APR-2 Owner Telegram signature and current worker admission'] },
  'owner_review.open': { pg: ['S4a R-APR-1/R-APR-2 Owner Telegram signature and current worker admission'] },
  'owner_review.respond': { pg: ['S4a R-APR-1/R-APR-2 Owner Telegram signature and current worker admission'] },
  'plan.answer': 'open',
  'replan.resolve_exhaustion': { pg: ['G4S4A-F-09 PostgreSQL R-ROLE-1'] },
  'replan.apply': { pg: ['MaterialReplanPersistsTaskFenceAndKeepsPriorEvidence'] },
  'replan.record_evidence': { pg: ['G4S4A-F-05 PostgreSQL authorizes Owner scope and constraint evidence'] },
  'replan.record_owner_evidence': { pg: ['G4S4A-F-05 PostgreSQL authorizes Owner scope and constraint evidence'] },
  'reasoning.checkpoint': 'open',
  'reasoning.notice': 'open',
  'usage.append': 'open',
  'effect.dispatch': { pg: ['I-EFF-1 dispatch requires a fresh start allow', 'I-DEP-1/I-RPL-1 a service binds its own intent'] },
  'effect.preplan_read': { pg: ['G4S4B-F-09 start is fenced when workflow check outlasts the'] },
  'effect.reconcile': { pg: ['G4S4B-F-07 settlement and retry require a live reconcile grant'] },
  'evidence.read': { pg: ['I-B-2 Product B reads no GoGo row', 'I-REV-2 a revoked grant empties the warm evidence cache'] },
  'evidence.export': { pg: ['S4a R-EXP-1 exact PostgreSQL document export requires a live export grant'] },
  'scope.read': { unit: ['S4a operator list and redrive are denied before Temporal'] },
  'agent.use': 'unwired', 'connector.read': 'unwired', 'cli.read': 'unwired', 'repository.read': 'unwired',
  'model.dispatch': 'unwired', 'handoff.send': 'unwired', 'handoff.accept': 'unwired', 'handoff.reassign': 'unwired',
  'handoff.complete': 'unwired', 'objection.close': 'unwired',
  'grant.delegate': { pg: ['I-DLG-1/2 and I-REV-1 delegation attenuates the parent'] },
  'grant.revoke': { pg: ['I-REV-3 PolicyAdmin retries across all three durable boundaries'] },
  'grant.issue_root': { pg: ['I-ROOT-1 and I-BIND-1 scope Owners provision live identities'] },
  'identity.bind': { pg: ['I-ROOT-1 and I-BIND-1 scope Owners provision live identities'] },
  'telegram.command.goal-status': 'open', 'telegram.command.goal-review': 'open', 'telegram.command.goal-review-node': 'open',
  'telegram.command.goal-repair': 'open', 'telegram.command.goal-end': 'open',
  'telegram.command.goal-approve': { pg: ['S4a R-APR-1/R-APR-2 Owner Telegram signature and current worker admission'] },
  'telegram.command.goal-reject': 'open', 'telegram.command.goal-request-changes': 'open',
  'telegram.command.goal-question': 'open', 'telegram.command.goal-answer': 'open', 'telegram.command.goal-run': 'open',
};

void test('I-GATE-1 every registry operation has an entry-point case, an open gap or no production caller', () => {
  const registry = OPERATION_REGISTRY.map(row => row.operationId).sort();
  assert.deepEqual(Object.keys(ENTRY_POINT_EVIDENCE).sort(), registry);
  for (const [operation, evidence] of Object.entries(ENTRY_POINT_EVIDENCE)) {
    if (typeof evidence === 'string') continue;
    const [text, titles] = 'pg' in evidence ? [integrationText, evidence.pg] : [unitText, evidence.unit];
    for (const title of titles) assert.ok(text.includes(`test('${title}`), `${operation}: no test titled "${title}" there`);
  }
  const unwired = Object.entries(ENTRY_POINT_EVIDENCE).filter(([, evidence]) => evidence === 'unwired').map(([operation]) => operation);
  for (const operation of unwired) {
    const callers = sources.filter(path => path !== join('src', 'contracts', 'policy.ts') && read(path).includes(`'${operation}'`));
    assert.deepEqual(callers, [], `${operation} gained a production caller: add its entry-point case`);
  }
});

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
