import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { lstat, readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { Client, Connection } from '@temporalio/client';
import { z } from 'zod';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { PublishReceiptSchema } from '../../src/execution/internal/publisher.ts';
import type { ExecutionRequest } from '../../src/contracts/execution.ts';
import { UsageLedgerRecordSchema } from '../../src/contracts/usage.ts';
import { scopeKey, withConnection, type ConnectionPool } from '../../src/persistence/postgres.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { pilotTarget } from '../../tools/g5-pilot-dispatch.ts';
import type { PilotConfig } from '../../tools/g5-pilot.ts';

export async function assertP09TerminalReport(t: TestContext, { admin, root, config, request, logicalRunId, cli, observedPublication }: {
  admin: ConnectionPool;
  root: string;
  config: PilotConfig;
  request: ExecutionRequest;
  logicalRunId: string;
  cli: (verb: string, ...args: string[]) => Promise<unknown>;
  observedPublication: unknown;
}) {
  const inbox = join(root, 'notices');
  const trace = join(root, 'p09-owner-deliveries.jsonl');
  const json = async (file: string) => JSON.parse(await readFile(file, 'utf8')) as unknown;
  const readDeliveries = async () => (await readFile(trace, 'utf8')).split('\n').filter(Boolean)
    .map(line => z.object({ eventId: z.string() }).passthrough().parse(JSON.parse(line)));
  assert.ok(config.dispatch);
  const { invocationId, attemptId, claimRequestId: requestId, path: { goalId, executionRunId } } = request;
  const goal = [scopeKey(request.path.scope), goalId];
  const query = (statement: string, args: unknown[] = goal) =>
    withConnection(admin, sql => sql.query(statement, args));
  const { rows: bindings } = await query(`SELECT request_id FROM v2.request_bindings WHERE (scope_id,goal_id)=($1,$2)`);
  assert.deepEqual(bindings, [{ request_id: config.dispatch.runId }]);
  const readClaims = async () => (await query(`SELECT request_id, run_id, disposition FROM v2.scheduler_claims
    WHERE (scope_id,goal_id)=($1,$2)`)).rows;
  const claims = await readClaims();
  assert.deepEqual(claims, [{ request_id: requestId, run_id: executionRunId, disposition: 'succeeded' }]);

  const finalizeArgs = [goalId, request.planDigest, String(request.scopeEpoch)];
  const receiptArgs = [...finalizeArgs, requestId];
  const publication = z.object({ published: PublishReceiptSchema }).passthrough().parse(await cli('receipt', ...receiptArgs));
  const { published } = publication;
  assert.partialDeepStrictEqual(observedPublication, published);
  const repository = pilotTarget.owner + '/' + pilotTarget.repo;
  assert.equal(new URL(published.url).pathname, '/' + repository + '/pull/' + published.number);
  const readUsage = async () => (await query(`SELECT body FROM v2.usage_ledger
    WHERE (scope_id,invocation_id)=($1,$2) ORDER BY kind`, [goal[0], invocationId]))
    .rows.map(row => UsageLedgerRecordSchema.parse(row.body));
  const usage = await readUsage();
  assert.deepEqual(usage.map(row => row.kind), ['reservation', 'settlement']);
  const settlement = usage[1];
  assert.partialDeepStrictEqual(settlement, { outcome: 'succeeded', invocation: {
    invocationId, agentRole: 'builder', work: { kind: 'execution', run: request.path, deliveryAttemptId: attemptId },
  } });

  const readTerminal = async () => ({
    head: (await query(`SELECT workflow_key, workflow_lineage, workflow_phase, workflow_sequence::int AS sequence
      FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)`)).rows,
    commands: (await query(`SELECT command_id, event_id, sequence::int, delivery_channel FROM v2.outbox
      WHERE (scope_id,goal_id)=($1,$2) AND workflow_control->>'kind'='complete'`)).rows,
    steps: (await query(`SELECT sequence::int, lineage, token FROM v2.workflow_steps
      WHERE (scope_id,goal_id)=($1,$2) AND phase='completed'`)).rows,
  });
  const readReports = async () => (await Promise.all((await readdir(inbox)).filter(name => !name.startsWith('.') && name.endsWith('.json'))
    .map(async name => {
      const file = join(inbox, name);
      const body = z.object({ status: z.string() }).passthrough().safeParse(await json(file)).data;
      if (body?.status !== 'completed') return null;
      const stat = await lstat(file, { bigint: true });
      assert.ok(stat.isFile());
      return { name, body, inode: stat.ino, mtime: stat.mtimeNs };
    }))).filter(report => report !== null);
  const beforeFinalize = await readTerminal();
  assert.equal(beforeFinalize.head.length, 1);
  const beforePhase = z.string().parse(beforeFinalize.head[0]?.workflow_phase);
  assert.ok(!['completed', 'cancelled', 'abandoned'].includes(beforePhase));
  assert.deepEqual(beforeFinalize.commands, []);
  assert.deepEqual(beforeFinalize.steps, []);
  assert.deepEqual(await readReports(), []);
  const beforeDeliveries = await readDeliveries();
  const firstFinalize = await cli('finalize', ...finalizeArgs);
  const terminal = await readTerminal();
  assert.equal(terminal.head.length, 1);
  assert.equal(terminal.commands.length, 1);
  assert.equal(terminal.steps.length, 1);
  const head = z.object({ workflow_phase: z.literal('completed'), workflow_key: z.string(), workflow_lineage: z.uuid(),
    sequence: z.int().positive() }).parse(terminal.head[0]);
  const result = { status: 'completed', sequence: head.sequence };
  assert.deepEqual(firstFinalize, result);
  assert.equal(head.workflow_lineage, beforeFinalize.head[0]?.workflow_lineage);
  assert.partialDeepStrictEqual(terminal.commands[0], { sequence: head.sequence });
  assert.partialDeepStrictEqual(terminal.steps[0], { sequence: head.sequence, lineage: head.workflow_lineage });

  const connection = Connection.lazy({ address: config.temporal.frontendAddress });
  try {
    const client = new Client({ connection, namespace: config.dispatch.namespace });
    const workflowId = opaqueWorkflowId(head.workflow_key);
    assert.equal(workflowId, logicalRunId);
    const readCompletion = () => connection.withAbortSignal(t.signal, () =>
      connection.withDeadline(Date.now() + 10_000, async () => {
        const latest = await client.workflow.getHandle(workflowId).describe();
        const run = client.workflow.getHandle(workflowId, latest.runId, { followRuns: false });
        const history = await run.fetchHistory();
        const first = history.events?.[0]?.workflowExecutionStartedEventAttributes;
        assert.equal(first?.firstExecutionRunId || latest.runId, head.workflow_lineage);
        assert.equal(latest.status.name, 'COMPLETED');
        const completions = history.events?.filter(event => event.workflowExecutionCompletedEventAttributes) ?? [];
        assert.equal(completions.length, 1);
        return { runId: latest.runId, eventId: String(completions[0]?.eventId) };
      }));
    const completion = await readCompletion();
    const effects = () => json(join(root, 'effects.json'));
    assert.partialDeepStrictEqual(await effects(), { launches: 1, pushes: 1, pulls: 1 });

    const binding = { owner: config.identities.owner.subject, logicalRunId, path: request.path, requestId, invocationId,
      repository, number: published.number, sha: published.sha };
    const deadline = Date.now() + 5_000;
    let reports = await readReports();
    while (reports.length === 0 && Date.now() < deadline) {
      await delay(100, undefined, { signal: t.signal });
      reports = await readReports();
    }
    const deliveries = (await readDeliveries()).slice(beforeDeliveries.length);
    t.diagnostic(JSON.stringify({ sha: execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
      logicalRunId, requestId, executionRunId, invocationId, repository, published, finalize: { args: ['finalize', ...finalizeArgs], result: firstFinalize },
      beforeFinalize, head, commands: terminal.commands, steps: terminal.steps,
      completion, receiverReports: reports.length, receiverDeliveries: deliveries.length }));
    assert.equal(reports.length, 1, 'Owner inbox did not acknowledge exactly one successful terminal report');
    const report = reports[0]!;
    assert.partialDeepStrictEqual(report.body, binding);
    const eventId = z.string().min(1).parse(report.body.eventId);
    assert.equal(report.name, canonicalDigest(eventId) + '.json', 'ACK must be the durable receiver file for the report ID');
    assert.equal(deliveries.length, 1, 'first finalize must call the Owner receiver once');
    assert.equal(deliveries[0]?.eventId, eventId);
    assert.deepEqual(await cli('reconcile', ...receiptArgs), result);
    assert.deepEqual(await cli('finalize', ...finalizeArgs), result);
    assert.deepEqual(await cli('receipt', ...receiptArgs), publication);
    assert.deepEqual(await readUsage(), usage);
    assert.deepEqual(await readClaims(), claims);
    assert.deepEqual(await readTerminal(), terminal);
    assert.deepEqual(await readCompletion(), completion);
    assert.deepEqual(await readReports(), reports);
    assert.deepEqual(await readDeliveries(), [...beforeDeliveries, ...deliveries], 'replay called the Owner receiver');
    assert.partialDeepStrictEqual(await effects(), { launches: 1, pushes: 1, pulls: 1 });
  } finally { await connection.close(); }
}
