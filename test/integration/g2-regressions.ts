import { PRE_TURN_AUTH_EXIT, PRE_TURN_AUTH_LABEL } from '../../src/launcher/pins.ts';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readdir, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { z } from 'zod';
import type { Product } from '../../src/contracts/scope.ts';
import { UsageLedgerRecordSchema } from '../../src/contracts/usage.ts';
import { DockerLauncher } from '../../src/launcher/docker.ts';
import type { DockerClient } from '../../src/launcher/docker.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { Effects } from '../../src/persistence/effects.ts';
import { reconcileReasoning } from '../../src/reasoning/reconcile.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionBroker, ConnectionPool } from '../../src/persistence/postgres.ts';
import { codexReply } from '../reasoning/codex-sample.ts';
import { evidence, gogo, productB } from '../contracts/fixtures.ts';
import { closeWindow, openWindow, reasoningFixture, seedReasoningScope } from './reasoning-fixture.ts';
import { fields } from './temporal-fixture.ts';

function latch() {
  let open!: () => void;
  const pending = new Promise<void>(resolve => { open = resolve; });
  return { open, pending };
}

const image = 'sha256:' + 'a'.repeat(64);
const dockerId = 'b'.repeat(64);
const sidecar = 'fixture-egress-codex';
const prompt = z.object({ evidence: z.array(z.object({ ref: z.unknown(), text: z.string() })).min(1) });

function launcherFixture(home: string, start: (input: string) => Promise<number>, { omitReceipt = false } = {}) {
  const launched: string[] = [];
  const runs = new Map<string, { code: number; command: readonly string[]; labels: Record<string, string> }>();
  const docker: DockerClient = async (args, options) => {
    let output = '';
    let exit = 0;
    if (args[0] === 'info') output = 'fixture-daemon';
    if (args[0] === 'image') output = image;
    if (args[0] === 'run') {
      const name = args[args.indexOf('--name') + 1] ?? assert.fail('container name missing');
      const input = prompt.parse(JSON.parse(options?.input ?? ''));
      const item = input.evidence[0]!;
      launched.push(item.text);
      const labels: Record<string, string> = {};
      for (const [index, value] of args.entries()) {
        if (value !== '--label') continue;
        const [key, label] = args[index + 1]!.split('=');
        assert.ok(key && label);
        labels[key] = label;
      }
      assert.ok(labels['gogo.v2.attempt']);
      exit = await start(item.text);
      runs.set(name, { code: exit, command: args.slice(args.indexOf(image) + 1), labels });
      output = exit ? '' : codexReply({
        kind: 'proposal', citations: [item.ref], summary: 'Stub proposal', claims: [
          { kind: 'verified_fact', statement: item.text, citation: item.ref, quote: item.text },
        ],
      });
      if (omitReceipt) output = '';
    }
    if (args[0] === 'container' && args[1] === 'inspect') {
      const name = args[2]!;
      const proxy = name === sidecar;
      const run = runs.get(name);
      output = JSON.stringify([{ Id: dockerId, Image: image, Name: '/' + name,
        Config: { Cmd: proxy ? ['proxy','codex'] : run?.command, Labels: proxy ? { 'gogo.v2.egress': 'codex' } : { ...run?.labels, [PRE_TURN_AUTH_LABEL]: 'v1' } },
        Mounts: proxy ? [{ Type: 'volume', Destination: '/run/egress', Name: name, RW: true }] : [],
        State: { Running: proxy, ExitCode: run?.code ?? 0, OOMKilled: false } }]);
    }
    return { code: exit, output, stderr: exit ? '401 Unauthorized' : '', interrupted: false };
  };
  return { launched, launcher: new DockerLauncher(docker, {
    image, egressImage: image, operatorHome: home, daemonId: 'fixture-daemon', egressPrefix: 'fixture-egress',
  }) };
}

async function launcherEnvironment(t: TestContext) {
  const home = await realpath(await mkdtemp(join(tmpdir(), 'g2-launcher-')));
  const root = join(home, 'snapshots');
  await mkdir(root);
  await mkdir(join(home, '.codex'));
  await writeFile(join(home, '.codex/auth.json'), '{}', { mode: 0o600 });
  const slots = new ProviderSlots(join(home, 'slots.sqlite'));
  t.after(async () => {
    slots.close();
    await rm(home, { recursive: true, force: true });
  });
  return { home, root, slots };
}

export async function g2DatabaseCases(t: TestContext, admin: ConnectionPool, broker: ConnectionBroker) {
  const bindingsA = await seedReasoningScope(admin, gogo);
  const bindingsB = await seedReasoningScope(admin, productB);
  const caseFixture = async (t: TestContext, bindings: typeof bindingsA, goalId: string, options?: Parameters<typeof reasoningFixture>[4]) => {
    const fixture = await reasoningFixture(admin, broker, bindings, goalId, options);
    // Retire this stub's remaining claim after the assertions. A running claim blocks every Goal in the database.
    t.after(() => withConnection(admin, async sql => {
      await sql.query(`UPDATE v2.reasoning_segments SET status='reconciled'
        WHERE (scope_id,goal_id)=($1,$2) AND status='running'`, fixture.keys);
    }));
    return fixture;
  };
  const openCaseWindow = async (t: TestContext, { scope, window }: { scope: Product; window: string }) => {
    // The database excludes overlapping windows even across products.
    await openWindow(admin, scope, window);
    t.after(() => closeWindow(admin, scope, window));
  };

  await t.test('R48-07 a live fence closes pre-plan dispatch before the database hold', async t => {
    const { home, root, slots } = await launcherEnvironment(t);
    const fixture = await caseFixture(t, bindingsA, 'preplan-live-fence');
    const turn = await fixture.begin();
    await openCaseWindow(t, fixture);
    fixture.snapshot.fence = true;
    const { launcher, launched } = launcherFixture(home, () => Promise.resolve(0));
    assert.equal(await fixture.run(await fixture.runtime(launcher, slots, root)), 'superseded');
    assert.deepEqual(launched, []);
    assert.equal((await fixture.dbState(turn.attempt.deliveryAttemptId)).start, false);
  });

  await t.test('R48-09 exhausted readback and late claims serialize in either order', async t => {
    for (const queued of [false, true]) {
      const fixture = await caseFixture(t, bindingsA, queued ? 'late-queued' : 'late-first');
      await fixture.begin();
      const input = fixture.anchor();
      if (queued) {
        assert.equal((await fixture.order.claim(input)).status, 'ready');
        assert.equal(await fixture.order.readReasoningClaim(input), 'running');
        assert.equal(await fixture.order.defer(input), 'queued');
      }
      assert.equal(await fixture.order.readReasoningClaim(input), 'unclaimed');
      assert.equal((await fixture.order.claim(input)).status, 'superseded');
      assert.equal(await fixture.order.readReasoningClaim(input), 'unclaimed', 'lost readback reply');
      assert.equal((await fixture.order.candidate(input)).status, 'superseded');
      const block = { id: '83690ad4-3704-427b-b424-ffeebaebb238', reason: 'GOAL_RETRY_BUDGET_EXHAUSTED' } as const;
      assert.equal(await fixture.order.block(input.ref, block), 'recorded');
      const resume = await fixture.execute({ ...fields(fixture.path, 'resume', input.cursor.sequence + 1),
        kind: 'goal_control', control: { kind: 'resume_blocked', blockId: block.id, evidence } });
      assert.equal(await fixture.order.resumeBlocked(input.ref, block.id), resume.sequence);
      await fixture.project();
      assert.equal(await fixture.order.readReasoningClaim(input), 'finished', 'late read cannot seal a disposed turn');
      const resumed = { ...fixture.anchor(), trigger: input.cursor };
      assert.equal((await fixture.order.claim(resumed)).status, 'ready');
      assert.equal(await fixture.order.defer(resumed), 'queued');
    }
  });

  await t.test('G2-02 pre-plan Owner turn uses the physical start fence without opening plan admission', async t => {
    const { home, root, slots } = await launcherEnvironment(t);
    const fixture = await caseFixture(t, bindingsA, 'g2-preplan');
    const turn = await fixture.begin();
    await openCaseWindow(t, fixture);
    const loaded = await fixture.store.load(fixture.path, fixture.sequence, false);
    assert.ok(loaded?.kind === 'ready');
    assert.deepEqual(loaded.ownerTask, { objective: fixture.create.goal.objective, question: 'What does the proof establish?' });
    const { launcher, launched } = launcherFixture(home, async () => {
      assert.deepEqual(await fixture.dbState(turn.attempt.deliveryAttemptId), { start: true, statuses: [] });
      return 0;
    });
    assert.equal(await fixture.run(await fixture.runtime(launcher, slots, root)), 'complete');
    assert.equal(launched.length, 1);
    assert.deepEqual(await fixture.dbState(turn.attempt.deliveryAttemptId), { start: true, statuses: ['confirmed'] });
    const head = await withConnection(admin, sql => sql.query(
      'SELECT plan_id,admission_open FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)', fixture.keys));
    assert.deepEqual(head.rows, [{ plan_id: null, admission_open: false }]);
  });

  await t.test('G2-04 an accepted answer reauthorizes after stop and resume and keeps its trigger', async t => {
    const fixture = await caseFixture(t, bindingsA, 'g2-answer', { approved: true });
    await fixture.begin();
    assert.equal((await fixture.order.claim(fixture.anchor())).status, 'ready');
    const wait = { kind: 'question', reference: evidence, epoch: 5, deadline: new Date(Date.now() + 60_000).toISOString() } as const;
    assert.equal(await fixture.order.finish(fixture.anchor(), fixture.path, { kind: 'reasoned', checkpoint: evidence, wait }), 'complete');
    await fixture.project();
    await fixture.execute({ ...fields(fixture.path, 'stop', 6), kind: 'goal_control', control: { kind: 'stop' } });
    await fixture.project();
    await fixture.execute({ ...fields(fixture.path, 'resume', 7), kind: 'goal_control', control: { kind: 'resume', evidence } });
    await fixture.project();
    const answer = await fixture.execute({ ...fields(fixture.path, 'answer', 8), kind: 'goal_control',
      control: { kind: 'answer', wait: evidence, epoch: 5, answer: evidence } });
    await fixture.project();
    const trigger = fixture.anchor().cursor;
    assert.equal(answer.sequence, trigger.sequence);
    assert.equal(await fixture.order.admit(fixture.anchor()), 'ok');
    await fixture.project();
    const claimed = { ...fixture.anchor(), trigger };
    assert.equal((await fixture.order.claim(claimed)).status, 'ready');
    const stored = await withConnection(admin, sql => sql.query(
      'SELECT workflow_control FROM v2.outbox WHERE (scope_id,goal_id,sequence)=($1,$2,$3)', [...fixture.keys, answer.sequence]));
    assert.deepEqual(stored.rows[0]?.workflow_control, { kind: 'answer', wait: evidence, epoch: 5, answer: evidence });
    await fixture.order.defer(claimed);
  });

  await t.test('G2-05 projected usage preserves the approved trigger and stop supersedes it', async t => {
    const { home, root, slots } = await launcherEnvironment(t);
    const fixture = await caseFixture(t, bindingsA, 'g2-usage', { approved: true });
    const turn = await fixture.begin();
    await openCaseWindow(t, fixture);
    const trigger = fixture.anchor().cursor;
    await fixture.appendPlanningUsage(trigger.sequence);
    await fixture.project();
    const claimed = { ...fixture.anchor(), trigger };
    assert.equal(claimed.cursor.sequence, trigger.sequence + 1);
    const pending = await fixture.store.load(fixture.path, trigger.sequence, false);
    assert.ok(pending?.kind === 'ready');
    assert.equal(pending.turn.invocation.invocationId, turn.invocation.invocationId);
    const selected = fixture.plan.tasks.find(task => task.path.taskId === turn.intent.path.taskId)!;
    assert.deepEqual(pending?.ownerTask, { objective: fixture.create.goal.objective, task: { title: selected.title, dod: selected.dod } });
    const { launcher } = launcherFixture(home, () => Promise.resolve(0));
    assert.equal(await fixture.run(await fixture.runtime(launcher, slots, root), claimed), 'complete');

    const stopped = await caseFixture(t, bindingsA, 'g2-stop', { approved: true });
    await stopped.begin();
    const stoppedTrigger = stopped.anchor().cursor;
    await stopped.execute({ ...fields(stopped.path, 'stop', stoppedTrigger.sequence), kind: 'goal_control', control: { kind: 'stop' } });
    await stopped.project();
    assert.equal((await stopped.order.claim({ ...stopped.anchor(), trigger: stoppedTrigger })).status, 'superseded');
  });

  await t.test('G2-07 another approved and enabled read tool cannot start the CLI launcher', async t => {
    const { home, root, slots } = await launcherEnvironment(t);
    const fixture = await caseFixture(t, bindingsA, 'g2-tool', { approved: true, wrongTool: true });
    const turn = await fixture.begin();
    await openCaseWindow(t, fixture);
    const { launcher, launched } = launcherFixture(home, () => Promise.resolve(0));
    const result = await fixture.run(await fixture.runtime(launcher, slots, root)).finally(() => {
      assert.deepEqual(launched, []);
    });
    assert.equal(result, 'superseded');
    assert.deepEqual(await fixture.dbState(turn.attempt.deliveryAttemptId), { start: undefined, statuses: [] });
    const segments = await withConnection(admin, sql => sql.query(
      'SELECT status FROM v2.reasoning_segments WHERE (scope_id,goal_id)=($1,$2)', fixture.keys));
    assert.deepEqual(segments.rows, [{ status: 'queued' }]);
  });

  await t.test('G2-09 unavailable CLI stays queued and an unacknowledged notice is redelivered with its original ID', async t => {
    const { home, root, slots } = await launcherEnvironment(t);
    const fixture = await caseFixture(t, bindingsA, 'g2-unavailable', { approved: true });
    const turn = await fixture.begin();
    await openCaseWindow(t, fixture);
    const notifications: string[] = [];
    const unavailable = launcherFixture(home, () => Promise.resolve(PRE_TURN_AUTH_EXIT));
    const run = await fixture.runtime(unavailable.launcher, slots, root, { notify(event) {
      assert.equal(event.code, 'provider_unavailable');
      assert.deepEqual(event.failure, { class: 'auth', exitCode: PRE_TURN_AUTH_EXIT, stderrTail: 'authentication rejected' });
      notifications.push(event.eventId);
      return notifications.length === 1 ? Promise.reject(new Error('stub send failed')) : Promise.resolve();
    } });
    const trigger = fixture.anchor().cursor;
    assert.equal(await fixture.run(run), 'queued');
    await fixture.project();
    assert.equal(fixture.snapshot.phase, 'executing');
    assert.equal(fixture.snapshot.wait, null);
    assert.equal(fixture.snapshot.reasoning, true);
    assert.deepEqual(await fixture.dbState(turn.attempt.deliveryAttemptId), { start: true, statuses: ['confirmed'] });
    const saved = await withConnection(admin, sql => sql.query(`SELECT body FROM v2.usage_ledger
      WHERE scope_id=$1 AND invocation_id=$2 AND kind='settlement'`, [fixture.keys[0], turn.invocation.invocationId]));
    const receipt = UsageLedgerRecordSchema.parse(saved.rows[0]?.body);
    assert.equal(receipt.kind, 'settlement');
    assert.deepEqual(receipt.invocation.requested, turn.invocation.requested);
    assert.deepEqual(receipt.units.inputTokens, { status: 'unknown', reason: 'not_reported' });
    assert.deepEqual(receipt.failure, { class: 'auth', exitCode: PRE_TURN_AUTH_EXIT, stderrTail: 'authentication rejected' });
    assert.deepEqual(notifications.length, 1);
    assert.equal(await fixture.run(run, { ...fixture.anchor(), trigger }), 'queued');
    assert.deepEqual(notifications, [notifications[0], notifications[0]]);
    const notices = await withConnection(admin, sql => sql.query(`SELECT delivered_at IS NOT NULL AS delivered FROM v2.outbox
      WHERE (scope_id,goal_id)=($1,$2) AND delivery_channel='reasoning-notice'`, fixture.keys));
    assert.deepEqual(notices.rows, [{ delivered: true }]);
    assert.equal(unavailable.launched.length, 1, 'the settled invocation must not replay');
    const replacement = await fixture.bindTurn(1);
    const available = launcherFixture(home, () => Promise.resolve(0));
    assert.equal(await fixture.run(await fixture.runtime(available.launcher, slots, root), { ...fixture.anchor(), trigger }), 'complete');
    assert.deepEqual(replacement.invocation.requested, turn.invocation.requested);
    assert.deepEqual(await fixture.dbState(replacement.attempt.deliveryAttemptId), { start: true, statuses: ['confirmed'] });
  });

  await t.test('R49-07 a legacy refusal fences its approved replacement and redelivers one reconciliation notice', async t => {
    const { home, root, slots } = await launcherEnvironment(t);
    const fixture = await caseFixture(t, bindingsA, 'r49-legacy-refusal', { approved: true });
    const turn = await fixture.begin();
    await openCaseWindow(t, fixture);
    // Persist the encrypted readback in its historical form, before entrypoint refusal proofs existed.
    const observe = fixture.store.observe.bind(fixture.store);
    t.mock.method(fixture.store, 'observe', (...args: Parameters<typeof observe>) => {
      const [path, sequence, request, observation, manifest, search] = args;
      const { preTurnRefusal, ...legacy } = observation.receipt;
      assert.equal(preTurnRefusal, 'auth');
      return observe(path, sequence, request, { ...observation, receipt: { ...legacy,
        failure: { class: 'auth', exitCode: 1, stderrTail: 'authentication rejected' } } }, manifest, search);
    });
    const { launcher, launched } = launcherFixture(home, () => Promise.resolve(PRE_TURN_AUTH_EXIT));
    const notices: { attempt: string; code: string; eventId: string }[] = [];
    const run = await fixture.runtime(launcher, slots, root, { notify(event) {
      notices.push(event);
      return notices.length === 2 ? Promise.reject(new Error('lost notice acknowledgement')) : Promise.resolve();
    } });
    const trigger = fixture.anchor().cursor;
    assert.equal(await fixture.run(run), 'queued');
    assert.deepEqual(await fixture.dbState(turn.attempt.deliveryAttemptId), { start: true, statuses: ['confirmed'] });
    const replacement = await fixture.bindTurn(1);
    for (let i = 0; i < 3; i++) {
      await fixture.project();
      await assert.rejects(fixture.run(run, { ...fixture.anchor(), trigger }), /requires reconciliation/);
    }
    assert.deepEqual(notices.map(n => n.code), ['provider_unavailable', 'reconciliation_required', 'reconciliation_required']);
    assert.ok(notices.every(n => n.attempt === turn.attempt.deliveryAttemptId));
    assert.equal(notices[1]!.eventId, notices[2]!.eventId);
    const persisted = await withConnection(admin, sql => sql.query(`SELECT n.event_id, o.delivered_at IS NOT NULL AS delivered
      FROM v2.reasoning_notices n JOIN v2.outbox o USING(scope_id,goal_id,event_id)
      WHERE (n.scope_id,n.goal_id)=($1,$2) AND n.code='reconciliation_required'`, fixture.keys));
    assert.deepEqual(persisted.rows, [{ event_id: notices[1]!.eventId, delivered: true }]);
    const pause = fixture.anchor();
    assert.equal(await fixture.order.pauseForReconciliation(pause), 'ok');
    await fixture.project();
    assert.equal(fixture.snapshot.phase, 'paused');
    assert.equal(await fixture.order.pauseForReconciliation(pause), 'blocked');
    assert.equal(await fixture.order.deliverNotice(fixture.path, () => assert.fail('duplicate workflow notice')), false);
    assert.deepEqual(await fixture.dbState(replacement.attempt.deliveryAttemptId), { start: undefined, statuses: [] });
    assert.equal(launched.length, 1);
  });

  await t.test('G2-06 Product B registers while GoGo holds the database claim and gets the same provider next', async t => {
    const { home, root, slots } = await launcherEnvironment(t);
    const first = await caseFixture(t, bindingsA, 'g2-gogo-first', { approved: true });
    const second = await caseFixture(t, bindingsA, 'g2-gogo-second', { approved: true, window: first.window });
    const other = await caseFixture(t, bindingsB, 'g2-product-b', { approved: true });
    await first.begin();
    await second.begin();
    const bTurn = await other.begin();
    await openCaseWindow(t, first);
    const entered = latch();
    const release = latch();
    const { launcher, launched } = launcherFixture(home, async text => {
      if (text.endsWith(first.path.goalId)) {
        entered.open();
        await release.pending;
      }
      return 0;
    });
    const active = first.run(await first.runtime(launcher, slots, root));
    try {
      await Promise.race([entered.pending, active.then(() => assert.fail('GoGo never launched'))]);
      assert.equal(await second.run(await second.runtime(launcher, slots, root)), 'queued');
      assert.equal(await other.run(await other.runtime(launcher, slots, root)), 'queued');
      const waiting = await withConnection(admin, sql => sql.query(`SELECT code FROM v2.reasoning_notices
        WHERE (scope_id,goal_id)=($1,$2)`, other.keys));
      assert.deepEqual(waiting.rows, [{ code: 'provider_busy' }], 'Product B must reach the provider queue before the DB claim');
    } finally {
      release.open();
      // Drain the launcher before teardown without masking a failed queue assertion.
      await active.catch(() => undefined);
    }
    assert.equal(await active, 'complete');
    const aTrigger = second.anchor().cursor;
    const bTrigger = other.anchor().cursor;
    await second.project();
    await other.project();
    await closeWindow(admin, gogo, first.window);
    await openCaseWindow(t, other);
    assert.equal(await second.run(await second.runtime(launcher, slots, root), { ...second.anchor(), trigger: aTrigger }), 'queued');
    assert.equal(await other.run(await other.runtime(launcher, slots, root), { ...other.anchor(), trigger: bTrigger }), 'complete');
    assert.deepEqual(await other.dbState(bTurn.attempt.deliveryAttemptId), { start: true, statuses: ['confirmed'] });
    assert.deepEqual(launched, ['Stub evidence for g2-gogo-first', 'Stub evidence for g2-product-b']);
    assert.equal(slots.read('codex'), null);
    assert.deepEqual(await readdir(root), []);
  });

  await t.test('G2-08 uncertain execution keeps both its reservation and the reconciliation claim', async t => {
    const { home, root, slots } = await launcherEnvironment(t);
    const fixture = await caseFixture(t, bindingsA, 'g2-uncertain', { approved: true });
    const turn = await fixture.begin();
    await openCaseWindow(t, fixture);
    const { launcher, launched } = launcherFixture(home, () => Promise.resolve(0), { omitReceipt: true });
    const run = await fixture.runtime(launcher, slots, root);
    const trigger = fixture.anchor().cursor;
    await assert.rejects(fixture.run(run), /Goal activity unavailable/);
    assert.deepEqual(await fixture.dbState(turn.attempt.deliveryAttemptId), { start: true, statuses: ['unknown'] });
    assert.equal(launched.length, 1);
    const prepared = await withConnection(admin, sql => sql.query(`SELECT body->>'window' AS window FROM v2.reasoning_turns
      WHERE (scope_id,goal_id,sequence,stage)=($1,$2,$3,'prepared')`, [...fixture.keys, trigger.sequence]));
    assert.deepEqual(prepared.rows, [{ window: fixture.window }]);
    await fixture.project();
    await assert.rejects(fixture.run(run, { ...fixture.anchor(), trigger }), /requires reconciliation/);
    const retained = await withConnection(admin, sql => sql.query(`SELECT w.calls,s.status
      FROM v2.reasoning_windows w JOIN v2.reasoning_segments s USING(scope_id)
      WHERE (w.scope_id,w.window_id,s.goal_id)=($1,$2,$3)`, [fixture.keys[0], fixture.window, fixture.path.goalId]));
    assert.deepEqual(retained.rows, [{ calls: 1, status: 'running' }]);
  });

  await t.test('G2-08 start rechecks the invocation window on database time and retains the count', async t => {
    const { home, root, slots } = await launcherEnvironment(t);
    const fixture = await caseFixture(t, bindingsA, 'g2-expiry', { approved: true });
    const turn = await fixture.begin();
    const { window } = fixture;
    await openCaseWindow(t, fixture);
    let resolverCalls = 0;
    const { launcher, launched } = launcherFixture(home, () => Promise.resolve(0));
    const result = await fixture.run(await fixture.runtime(launcher, slots, root, {
      async resolveEffect(...args) {
        if (++resolverCalls === 3) await closeWindow(admin, gogo, window);
        return fixture.resolve(...args);
      },
    })).finally(() => {
      assert.deepEqual(launched, []);
    });
    assert.equal(result, 'superseded');
    assert.equal(resolverCalls, 3);
    assert.deepEqual(await fixture.dbState(turn.attempt.deliveryAttemptId), { start: false, statuses: ['unknown','absent'] });
    const windowState = await withConnection(admin, sql => sql.query(
      'SELECT calls FROM v2.reasoning_windows WHERE (scope_id,window_id)=($1,$2)', [scopeKey(gogo), window]));
    assert.deepEqual(windowState.rows, [{ calls: 1 }]);
  });

  await t.test('G2-14 a concurrent window closure waits for the physical start transaction', async t => {
    const { home, root, slots } = await launcherEnvironment(t);
    const fixture = await caseFixture(t, bindingsA, 'g2-window-lock');
    const turn = await fixture.begin();
    await openCaseWindow(t, fixture);
    const authorize = fixture.store.authorizeStart.bind(fixture.store);
    let calls = 0;
    let blocked = false;
    t.mock.method(fixture.store, 'authorizeStart', async (...args: Parameters<typeof authorize>) => {
      const facts = await authorize(...args);
      if (++calls === 3) {
        try {
          await withConnection(admin, client => transaction(client, async sql => {
            await sql.query("SET LOCAL lock_timeout='200ms'");
            await sql.query('UPDATE v2.reasoning_windows SET ends_at=clock_timestamp() WHERE scope_id=$1 AND window_id=$2',
              [fixture.keys[0], fixture.window]);
          }));
        } catch (error) {
          if (!(error instanceof Error && 'code' in error && error.code === '55P03')) throw error;
          blocked = true;
        }
      }
      return facts;
    });
    const { launcher } = launcherFixture(home, () => Promise.resolve(0));
    assert.equal(await fixture.run(await fixture.runtime(launcher, slots, root)), 'complete');
    assert.equal(blocked, true, 'closure committed between the final window read and started_at');
    await closeWindow(admin, fixture.scope, fixture.window);
    assert.deepEqual(await fixture.dbState(turn.attempt.deliveryAttemptId), { start: true, statuses: ['confirmed'] });
  });

  for (const change of ['revoked','expired'] as const) {
    await t.test(`G2-12 ${change} evidence denies output but permits receipt settlement and #43 readback`, async t => {
      const { home, root, slots } = await launcherEnvironment(t);
      const fixture = await caseFixture(t, bindingsA, 'g2-readback-' + change);
      const turn = await fixture.begin();
      await openCaseWindow(t, fixture);
      const observe = fixture.store.observe.bind(fixture.store);
      let digest: string | undefined;
      t.mock.method(fixture.store, 'observe', async (...args: Parameters<typeof observe>) => {
        await observe(...args);
        digest = canonicalDigest(args[3]);
        throw new Error('fixture lost dispatch acknowledgement');
      });
      t.mock.method(fixture.store, 'settle', () => Promise.reject(new Error('fixture worker exited before settlement')));
      const { launcher, launched } = launcherFixture(home, () => Promise.resolve(0));
      await assert.rejects(fixture.run(await fixture.runtime(launcher, slots, root)), /Goal activity unavailable/);
      assert.deepEqual(await fixture.dbState(turn.attempt.deliveryAttemptId), { start: true, statuses: ['unknown'] });
      assert.ok(digest);
      const brain = turn.args.input.brain;
      await withConnection(admin, sql => change === 'revoked'
        ? sql.query('DELETE FROM v2.source_acl WHERE scope_id=$1 AND brain_id=$2', [fixture.keys[0], brain])
        : sql.query("UPDATE v2.documents SET expires_at=clock_timestamp()-interval '1 second' WHERE scope_id=$1 AND brain_id=$2",
          [fixture.keys[0], brain]));
      await assert.rejects(fixture.store.readObserved(fixture.path, turn));
      const effects = new Effects(broker, fixture.resolve, () => Promise.reject(new Error('unexpected authorization')));
      assert.equal(await reconcileReasoning(effects, fixture.store, fixture.path, turn, () => Promise.resolve(evidence)), 'confirmed');
      await withConnection(admin, async sql => {
        const receipt = await sql.query("SELECT evidence_digest FROM v2.effect_receipts WHERE scope_id=$1 AND attempt_id=$2 AND status='confirmed'",
          [fixture.keys[0], turn.attempt.deliveryAttemptId]);
        assert.deepEqual(receipt.rows, [{ evidence_digest: digest }]);
        const ledger = await sql.query("SELECT body FROM v2.usage_ledger WHERE scope_id=$1 AND invocation_id=$2 AND kind='settlement'",
          [fixture.keys[0], turn.invocation.invocationId]);
        const settled = UsageLedgerRecordSchema.parse(ledger.rows[0]?.body);
        assert.equal(settled.kind, 'settlement');
        assert.deepEqual(settled.units.inputTokens, { status: 'reported', value: 13504 });
      });
      assert.equal(launched.length, 1);
      await withConnection(admin, sql => sql.query(`UPDATE v2.reasoning_turns SET body=jsonb_set(body,'{digest}',to_jsonb(repeat('f',64)))
        WHERE (scope_id,goal_id,stage,invocation_id)=($1,$2,'readback',$3)`, [...fixture.keys, turn.invocation.invocationId]));
      await assert.rejects(fixture.store.readRecoveryReceipt(fixture.path, fixture.sequence, turn.invocation.invocationId));
    });
  }
}
