import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
import type { TestContext } from 'node:test';
import { promisify } from 'node:util';
import { z } from 'zod';
import { planBytes, planDigest } from '../../src/contracts/digests.ts';
import { PlanVersionSchema } from '../../src/contracts/domain.ts';
import type { UsageInvocation } from '../../src/contracts/usage.ts';
import { pilotPlanningWindow } from '../../src/entry/g5-pilot-dispatch-config.ts';
import { BenchmarkLedger, judgeReserveMicros, reserveG3 } from '../../src/persistence/benchmark.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { postgresPool, scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { pilotBudgetDigest, PilotBudgetWindowSchema } from '../../src/reasoning/routes.ts';
import { assertPilotBuilderBudget, pilotPlanPath } from '../../tools/g5-pilot-dispatch.ts';
import { identityResolver, readPilotSecret } from '../../tools/g5-pilot.ts';
import { effectAuthority, evidence, hash, planAuthority, planningMetadata } from '../contracts/fixtures.ts';
import { pilotArtifactSigner } from './g5-pilot.ts';
import { withPilotTopology } from './temporal-topology.ts';

const exec = promisify(execFile);
const receipt = z.object({
  proofDigest: z.string(), windowId: z.string(), closedAt: z.iso.datetime({ offset: true }),
  originalEndsAt: z.iso.datetime({ offset: true }),
}).passthrough();

export function g5WindowCloseCase(t: TestContext, testCase: 'A-02' | 'A-03') {
  return withPilotTopology(t, async ({ files, temporal, admin }) => {
    await files.run('commission', temporal);
    const config = { ...files.config, temporal };
    const scope = scopeKey(config.scope);
    const { owner } = config.identities;
    const query = (text: string, args: unknown[] = []) => withConnection(admin, sql => sql.query(text, args));
    const dbTime = async () => z.date().parse((await query('SELECT clock_timestamp() AS now')).rows[0]?.now).getTime();
    const app = postgresPool((await readPilotSecret(config.database.app)).toString().trim(), 2);
    const observer = postgresPool((await readPilotSecret(config.database.doctor)).toString().trim(), 1);
    const writer = postgresPool((await readPilotSecret(config.database.bootstrap!)).toString().trim(), 1);
    try {
      const journal = new FileDenialJournal(config.custody.directory, config.custody.witness,
        await readPilotSecret(config.custody.keyFile));
      const resolve = identityResolver(config, app, journal, observer);
      await query(`UPDATE v2.memberships SET purposes=purposes || ARRAY['command']::v2.id[],
        privileges=privileges || ARRAY['command','finance'] WHERE (scope_id,actor_id)=($1,$2)`, [scope, owner.subject.actorId]);
      const { broker: { transactions }, context } = await resolve('owner');
      const privateFile = await files.file('close.key', files.ownerKey.privateKey.export({ type: 'pkcs8', format: 'pem' }));
      const sign = pilotArtifactSigner(files.directory, privateFile, owner.publicKeyFile, t.signal);
      const startRun = async (runId: string, previousClose?: string, beforeIntake = false) => {
        const path = pilotPlanPath(config, runId);
        const windowId = pilotPlanningWindow(runId);
        const configFile = await files.file(runId + '.json', JSON.stringify({ ...config, dispatch: { ...config.dispatch, runId } }));
        const cliProcess = (action: string, ...args: string[]) => exec(process.execPath,
          ['--import', 'tsx', 'test/integration/g5-pilot-cli.ts', files.testPinPath, action, configFile, ...args], { signal: t.signal });
        const cli = async (action: string, ...args: string[]) => JSON.parse((await cliProcess(action, ...args)).stdout) as unknown;
        const now = await dbTime();
        const endsAt = new Date(now + 119 * 60_000).toISOString();
        const terms = await files.file(runId + '-window.json', JSON.stringify({
          startsAt: new Date(previousClose ? Math.max(now, Date.parse(previousClose) + 1) : now - 1000).toISOString(), endsAt, maxCalls: 5, openRouterCapMicros: 2_000_000,
          openRouterSecretRef: '/fixtures/openrouter', claudeSecretRef: '/fixtures/claude',
        }));
        assert.deepEqual(await cli('provision-planning-window', terms), { scope: config.scope, window: windowId });
        const keys = [scope, path.goalId];
        if (!beforeIntake) {
          // Deterministic stopped projection. Each AC controls the underlying work independently.
          await query('INSERT INTO v2.goals VALUES ($1,$2,$3,$4,$5)',
            [...keys, owner.subject.principalId, owner.subject.actorId,
              { environmentId: config.environmentId, path, owner: owner.subject, phase: 'cancelled' }]);
          await query(`INSERT INTO v2.goal_heads(scope_id,goal_id,scope_epoch,workflow_key,workflow_phase,
            sequence,workflow_sequence,workflow_token) VALUES ($1,$2,$3,$4,'cancelled',3,3,$5)`,
          [...keys, context.scopeEpoch, workflowKey(config.environmentId, path), hash]);
          await query('INSERT INTO v2.inbox VALUES ($1,$2,$3,$3,$4,$5,$6,$7)',
            [...keys, runId + '-create', owner.subject.actorId, owner.subject.principalId, hash, { sequence: 1 }]);
          await query('INSERT INTO v2.request_bindings VALUES ($1,$2,$3,$4,$5,$6)',
            [config.environmentId, scope, 'g5-pilot', runId, path.goalId, runId + '-create']);
        }
        const claims = { version: 1, action: 'close-window', environmentId: config.environmentId, policyDigest: config.policyDigest,
          scope: config.scope, owner: owner.subject, runId, goalId: path.goalId, windowId, generation: 0,
          expiresAt: new Date(await dbTime() + 120_000).toISOString(), reason: evidence, evidence };
        const proof = await sign('close-window', runId + '-proof', claims);
        const close = async (target = windowId, proofFile = proof) => receipt.parse(await cli('close-window', target, proofFile));
        const closeWithoutAck = async () => { await cliProcess('close-window', windowId, proof); };
        const invocation = (invocationId: string): UsageInvocation => ({
          version: 1, invocationId, scope: path.scope, costCenterId: 'pilot', brainId: null,
          work: { kind: 'planning', planningWorkId: path.planId, goalId: path.goalId }, issueId: '483',
          agentRole: 'benchmark-judge', phase: 'evaluate', traceId: invocationId, correlationId: invocationId,
          requested: { provider: 'openrouter', model: 'fixture/judge', family: 'fixture' },
          route: 'api', billingAccountId: 'pilot', reservedAt: new Date().toISOString(),
        });
        const ledger = new BenchmarkLedger(transactions, context, windowId);
        const settle = (call: UsageInvocation) => {
          const unknownUnit = { status: 'unknown', reason: 'not_reported' } as const;
          return ledger.settle({
            version: 1, kind: 'settlement', invocation: call, recordId: call.invocationId + '-settled',
            recordedAt: new Date().toISOString(), outcome: 'failed', served: null, providerRequestId: call.invocationId + '-receipt',
            raw: [{ source: 'unavailable', reason: 'not_reported' }],
            units: { inputTokens: unknownUnit, outputTokens: unknownUnit, cacheReadTokens: unknownUnit, cacheWriteTokens: unknownUnit,
              reasoningTokens: unknownUnit, cliMilliseconds: unknownUnit, inputAccounting: 'unknown', outputAccounting: 'unknown' },
            cost: { kind: 'provider_billed', amount: '0.125', currency: 'USD', sourceId: 'provider', sourceVersion: 'v1', billingPeriod: 'fixture' },
          });
        };
        const snapshot = async () => {
          const windowKeys = [scope, windowId];
          return {
            window: (await query('SELECT * FROM v2.reasoning_windows WHERE (scope_id,window_id)=($1,$2)', windowKeys)).rows,
            reservations: (await query('SELECT * FROM v2.g3_reservations WHERE (scope_id,window_id)=($1,$2) ORDER BY invocation_id',
              windowKeys)).rows,
            usage: (await query(`SELECT l.* FROM v2.usage_ledger l JOIN v2.usage_reservations u USING (scope_id,invocation_id)
              WHERE (u.scope_id,u.goal_id)=($1,$2) ORDER BY l.invocation_id,l.record_id`, keys)).rows,
            invocations: (await query(`SELECT invocation_id FROM v2.usage_reservations
              WHERE (scope_id,goal_id)=($1,$2) ORDER BY invocation_id`, keys)).rows,
            receipts: (await query('SELECT * FROM v2.g3_window_close_receipts WHERE (scope_id,window_id)=($1,$2)', windowKeys)).rows,
          };
        };
        return { path, keys, windowId, endsAt, close, closeWithoutAck, proof, claims, ledger, invocation, settle, snapshot };
      };

      const waitForFence = async (functionName: 'close_g3_window' | 'reserve_g3') => {
        const signal = AbortSignal.any([t.signal, AbortSignal.timeout(10_000)]);
        for (;;) {
          const { rows: [row] } = await query(`SELECT EXISTS (SELECT 1 FROM pg_stat_activity
            WHERE wait_event_type='Lock' AND wait_event='advisory' AND query LIKE $1) AS waiting`,
          ['SELECT v2.' + functionName + '(%']);
          if (row?.waiting) return;
          await delay(25, undefined, { signal });
        }
      };

      if (testCase === 'A-02') {
        const run = await startRun('pilot-blockers');
        const { path, keys } = run;
        const taskPath = { ...path, taskId: 'task' };
        const template = planAuthority().plan;
        const tasks = [{ ...template.tasks[0]!, path: taskPath }];
        const rootWindow = PilotBudgetWindowSchema.parse((await run.snapshot()).window[0]);
        const plan = PlanVersionSchema.parse({ ...template, path, tasks, budgetPolicyDigest: pilotBudgetDigest(rootWindow, 'pilot', 'pilot'),
          planning: planningMetadata({ requestedBy: template.requestedBy, tasks, evidence: template.evidence }) });
        const sample = effectAuthority({ ...planAuthority(), plan }, null);
        const attempt = 'blocked-execution';
        const executionKey = [...keys, path.planId, taskPath.taskId, attempt];
        const executionPath = { ...taskPath, executionRunId: attempt };
        const execution = { ...sample.execution, path: executionPath, planDigest: planDigest(plan), state: 'failed' };
        await query('INSERT INTO v2.plan_versions VALUES ($1,$2,$3,$4,$5,$6,$7)',
          [...keys, path.planId, plan.revision, planDigest(plan), plan, planBytes(plan)]);
        await query('INSERT INTO v2.plan_tasks VALUES ($1,$2,$3,$4)', [...keys, path.planId, taskPath.taskId]);
        await query('INSERT INTO v2.executions(scope_id,goal_id,plan_id,task_id,run_id,body) VALUES ($1,$2,$3,$4,$5,$6)',
          [...executionKey, execution]);
        const expiresAt = new Date(await dbTime() - 1000).toISOString();
        const lease = { ...sample.lease, path: executionPath, expiresAt, state: 'held' };
        const raceWriter = async (write: (sql: Sql) => Promise<unknown>, reason: RegExp) => {
          const before = await run.snapshot();
          let denial: Promise<void> | undefined;
          await withConnection(writer, client => transaction(client, async sql => {
            await write(sql);
            // A second claim writer can reach binding while close must wait for this writer.
            assert.deepEqual((await query(
              "SELECT pg_try_advisory_xact_lock_shared(hashtextextended($1 || '/' || $2, 38002)) AS admitted", keys,
            )).rows, [{ admitted: true }]);
            denial = assert.rejects(run.close(), reason);
            void denial.catch(() => {});
            await waitForFence('close_g3_window');
          }));
          await denial;
          assert.deepEqual(await run.snapshot(), before);
        };
        await raceWriter(sql => sql.query(`INSERT INTO v2.leases
          (scope_id,goal_id,plan_id,task_id,run_id,worktree_id,lease_id,epoch,scope_epoch,state,expires_at,body)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
        [...executionKey, lease.worktreeId, lease.leaseId, lease.epoch, lease.scopeEpoch, lease.state, expiresAt, lease]),
        /window_close_lease_live/u);
        const deny = async (reason: RegExp) => {
          const before = await run.snapshot();
          assert.equal(before.receipts.length, 0);
          await assert.rejects(run.close(), reason);
          assert.deepEqual(await run.snapshot(), before);
        };
        const leaseState = (state: 'stop_unconfirmed' | 'released') => query(`UPDATE v2.leases
          SET state=$3,body=jsonb_set(body,'{state}',to_jsonb($3::text)) WHERE (scope_id,lease_id)=($1,$2)`,
        [scope, lease.leaseId, state]);
        await leaseState('stop_unconfirmed');
        await deny(/window_close_lease_live/u);
        await leaseState('released');
        const executionState = (state: 'running' | 'failed', sql: Pick<Sql, 'query'> = { query }) => sql.query(`
          UPDATE v2.executions SET body=jsonb_set(body,'{state}',to_jsonb($3::text)) WHERE (scope_id,run_id)=($1,$2)`,
        [scope, attempt, state]);
        await raceWriter(sql => executionState('running', sql), /window_close_execution_live/u);
        await executionState('failed');

        const pending = run.invocation('settlement-blocker');
        assert.equal(await run.ledger.reserve(pending), true);
        await deny(/window_close_settlement_pending/u);
        await run.settle(pending);
        const settled = await run.snapshot();
        const closed = await run.close();
        const after = await run.snapshot();
        assert.equal(after.receipts.length, 1);
        assert.deepEqual(after.window, [{ ...settled.window[0], ends_at: new Date(closed.closedAt) }]);
        await transactions.run(context, { purpose: 'command', action: 'read' },
          sql => assertPilotBuilderBudget(sql, path, run.windowId, 'pilot'));
        assert.deepEqual(after.usage, settled.usage);
        assert.deepEqual(after.reservations, settled.reservations);
        return;
      }

      const run = await startRun('pilot-reserve-first');
      const { rows: [privileges] } = await query(`SELECT
        has_function_privilege('v2_provision',p.oid,'EXECUTE') AS provision,
        has_function_privilege('v2_app',p.oid,'EXECUTE') AS app,
        has_function_privilege('g5_check_ingest',p.oid,'EXECUTE') AS verification
        FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname='v2' AND p.proname='close_g3_window'`);
      assert.deepEqual(privileges, { provision: false, app: false, verification: true });
      const proof = JSON.parse(await readFile(run.proof, 'utf8')) as { signature: string };
      const forged = await files.file('tampered-window.json', JSON.stringify({ ...proof,
        claims: { ...run.claims, evidence: { ...evidence, evidenceId: 'other-evidence' } } }));
      const baseline = await run.snapshot();
      await assert.rejects(run.close('other-window'), /window_close_binding/u);
      await assert.rejects(run.close(run.windowId, forged), /window_close_signature/u);
      assert.deepEqual(await run.snapshot(), baseline);

      const call = run.invocation('reserve-winner');
      let deniedClose: Promise<void> | undefined;
      await transactions.run(context, { purpose: 'command', action: 'read' }, async sql => {
        assert.equal(await reserveG3(sql, run.windowId, call, judgeReserveMicros), true);
        deniedClose = assert.rejects(run.close(), /window_close_settlement_pending/u);
        void deniedClose.catch(() => {});
        await waitForFence('close_g3_window');
      });
      await deniedClose;
      const booked = await run.snapshot();
      assert.equal(booked.reservations.length, 1);
      assert.equal(booked.receipts.length, 0);
      assert.equal(z.date().parse(booked.window[0]?.ends_at).toISOString(), run.endsAt);
      assert.deepEqual(booked.usage.map(row => row.kind), ['reservation']);
      await run.settle(call);
      const [first, second] = await Promise.all([run.close(), run.close(), run.closeWithoutAck()]);
      assert.deepEqual(first, second);
      assert.deepEqual(await run.close(), second);
      const after = await run.snapshot();
      assert.equal(after.receipts.length, 1);
      assert.equal(after.receipts[0]?.proof_digest, second.proofDigest);
      assert.equal(after.reservations.length, 1);
      assert.equal(after.usage.filter(row => row.kind === 'settlement').length, 1);

      // Let A close before choosing the next interval's lower bound.
      const next = await startRun('pilot-close-first', second.closedAt);
      const nextBaseline = await next.snapshot();
      // Pause the close transaction at its receipt insert, while it still owns the Goal fence.
      await query(`CREATE FUNCTION v2.test_pause_close_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN PERFORM pg_advisory_xact_lock(48303); RETURN NEW; END $$;
        CREATE TRIGGER test_pause_close_receipt BEFORE INSERT ON v2.g3_window_close_receipts
        FOR EACH ROW EXECUTE FUNCTION v2.test_pause_close_receipt()`);
      let closing: Promise<z.infer<typeof receipt>> | undefined;
      let losingReserve: Promise<boolean> | undefined;
      await withConnection(writer, sql => transaction(sql, async lock => {
        await lock.query('SELECT pg_advisory_xact_lock(48303)');
        closing = next.close();
        void closing.catch(() => {});
        await waitForFence('close_g3_window');
        losingReserve = next.ledger.reserve(next.invocation('reserve-loser'));
        void losingReserve.catch(() => {});
        await waitForFence('reserve_g3');
      }));
      const winner = await closing;
      assert.ok(winner);
      assert.equal(await losingReserve, false);
      const nextAfter = await next.snapshot();
      assert.deepEqual(nextAfter.window, [{ ...nextBaseline.window[0], ends_at: new Date(winner.closedAt) }]);
      assert.deepEqual(nextAfter.usage, []);
      assert.deepEqual(nextAfter.invocations, []);
      assert.deepEqual(nextAfter.reservations, []);
      assert.equal(nextAfter.receipts.length, 1);
      assert.deepEqual(await next.close(), winner);

      const preIntake = await startRun('pilot-before-intake', winner.closedAt, true);
      assert.equal((await preIntake.close()).windowId, preIntake.windowId);
    } finally { await Promise.all([app.end(), observer.end(), writer.end()]); }
  });
}
