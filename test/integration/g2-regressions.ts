import type { DenialAuthority } from '../../src/persistence/postgres.ts';
import { PRE_TURN_AUTH_EXIT, PRE_TURN_AUTH_LABEL } from '../../src/launcher/pins.ts';
import { randomUUID } from 'node:crypto';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readdir, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import type { TestContext } from 'node:test';
import { z } from 'zod';
import type { Product } from '../../src/contracts/scope.ts';
import { UsageLedgerRecordSchema } from '../../src/contracts/usage.ts';
import { DockerLauncher } from '../../src/launcher/docker.ts';
import type { DockerClient } from '../../src/launcher/docker.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { allowsWorkflowDispatch } from '../../src/temporal/workflows/protocol.ts';
import type { Anchor, Incident, Turn } from '../../src/temporal/workflows/protocol.ts';
import { Effects, reconcileTaskResource } from '../../src/persistence/effects.ts';
import { ROUTES } from '../../src/reasoning/routes.ts';
import { openRouterTurn } from '../../src/reasoning/api-turn.ts';
import { reconcileReasoning } from '../../src/reasoning/reconcile.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionBroker, ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { codexReply } from '../reasoning/codex-sample.ts';
import { evidence, gogo, productB } from '../contracts/fixtures.ts';
import { closeWindow, openWindow, proofText, reasoningFixture, seedReasoningScope } from './reasoning-fixture.ts';
import { fields } from './temporal-fixture.ts';
import { assertPolicyDenial } from './pg-fixture.ts';

function latch() {
  let open!: () => void;
  const pending = new Promise<void>(resolve => { open = resolve; });
  return { open, pending };
}

const image = 'sha256:' + 'a'.repeat(64);
const dockerId = 'b'.repeat(64);
const holderId = 'c'.repeat(64);
const helperId = 'd'.repeat(64);
const prompt = z.object({ evidence: z.array(z.object({ ref: z.unknown(), text: z.string() })).min(1) });
const fixtureEntrypoint = ['node', '--disable-warning=ExperimentalWarning', '--experimental-strip-types',
  '/opt/agent/container-entry.ts'];

export function launcherFixture(home: string, start: (input: string) => Promise<number>,
  { omitReceipt = false, critique = false, malformedCritique = false, malformedCodexLine = false, extraClaudeModel = false } = {}) {
  const provider = critique ? 'claude' : 'codex';
  const sidecar = 'fixture-egress-' + provider;
  const launched: string[] = [];
  const runs = new Map<string, { code: number; command: readonly string[]; labels: Record<string, string>;
    volume: string; tree: string }>();
  const volumes = new Map<string, { labels: Record<string, string>; size: number }>();
  let holderName = '';
  let holderVolume = '';
  let holderPresent = false;
  let helperName = '';
  let helperVolume = '';
  let helperPresent = false;
  let agentName = '';
  const labelsOf = (args: readonly string[]) => Object.fromEntries(args.flatMap((value, index) => {
    if (value !== '--label') return [];
    const [key, label] = args[index + 1]!.split('=');
    return key && label ? [[key, label]] : [];
  }));
  const docker: DockerClient = async (args, options) => {
    let output = '';
    let exit = 0;
    if (args[0] === 'info') output = 'fixture-daemon';
    if (args[0] === 'image') output = JSON.stringify([{ Id: image, Config: { Entrypoint: fixtureEntrypoint } }]);
    if (args[0] === 'volume' && args[1] === 'inspect') {
      const volume = volumes.get(args[2]!);
      if (!volume) return { code: 1, output: '[]', interrupted: false,
        stderr: `Error response from daemon: get ${args[2]}: no such volume` };
      output = JSON.stringify([{ Name: args[2], Driver: 'local', Mountpoint: `/volumes/${args[2]}/_data`, Labels: volume.labels,
        Options: { type: 'tmpfs', device: 'tmpfs', o: 'nosuid,nodev,noexec,size=1048576' } }]);
    }
    if (args[0] === 'volume' && args[1] === 'ls') {
      const filter = args[args.indexOf('--filter') + 1] ?? '';
      const expected = /^name=\^(.+)\$$/.exec(filter)?.[1];
      output = expected && volumes.has(expected) ? expected : '';
    }
    if (args[0] === 'volume' && args[1] === 'create') {
      const name = args.at(-1)!;
      volumes.set(name, { labels: labelsOf(args), size: 0 });
      output = name;
    }
    if (args[0] === 'volume' && args[1] === 'rm') volumes.delete(args[2]!);
    if (args[0] === 'run' && args.includes('credential-hold')) {
      holderName = args[args.indexOf('--name') + 1]!;
      holderPresent = true;
      holderVolume = /src=([^,]+)/.exec(args.find(value => value.includes('dst=/run/turn-login')) ?? '')?.[1]
        ?? assert.fail('holder volume missing');
      output = holderId;
    }
    if (args[0] === 'create' && args.includes('credential-write')) {
      helperName = args[args.indexOf('--name') + 1]!;
      helperPresent = true;
      helperVolume = /src=([^,]+)/.exec(args.find(value => value.includes('dst=/run/turn-login')) ?? '')?.[1]
        ?? assert.fail('helper volume missing');
      output = helperId;
    }
    if (args[0] === 'start' && args.at(-1) === helperId) {
      const input = options?.input;
      assert.ok(input && typeof input !== 'string');
      let size = 0;
      for await (const value of input as AsyncIterable<unknown>) {
        if (!Buffer.isBuffer(value)) return assert.fail('helper input must be bytes');
        size += value.length;
      }
      volumes.get(helperVolume)!.size = size;
    }
    if (args[0] === 'run' && args.includes('credential-probe')) {
      const volume = /src=([^,]+)/.exec(args.find(value => value.includes('dst=/run/turn-login')) ?? '')?.[1]
        ?? assert.fail('probe volume missing');
      output = JSON.stringify({ uid: 10001, gid: 10001, mode: 0o600, size: volumes.get(volume)?.size ?? 0 });
    }
    if (args[0] === 'create' && !args.includes('credential-write')) {
      agentName = args[args.indexOf('--name') + 1] ?? assert.fail('container name missing');
      const labels = labelsOf(args);
      assert.ok(labels['gogo.v2.attempt']);
      const volume = /src=([^,]+)/.exec(args.find(value => value.includes('dst=/run/turn-login')) ?? '')?.[1]
        ?? assert.fail('agent volume missing');
      const tree = /src=([^,]+)/.exec(args.find(value => value.includes('dst=/repo')) ?? '')?.[1]
        ?? assert.fail('agent tree missing');
      runs.set(dockerId, { code: 0, command: args.slice(args.indexOf(image) + 1), labels, volume, tree });
      output = dockerId;
    }
    if (args[0] === 'start' && args.at(-1) === dockerId) {
      const inputText = options?.input;
      assert.equal(typeof inputText, 'string');
      if (typeof inputText !== 'string') return assert.fail('prompt missing');
      const input = prompt.parse(JSON.parse(inputText));
      const item = input.evidence[0]!;
      launched.push(item.text);
      exit = await start(item.text);
      const run = runs.get(dockerId) ?? assert.fail('agent create missing');
      runs.set(dockerId, { ...run, code: exit });
      output = exit ? '' : codexReply({
        kind: 'proposal', citations: [item.ref], summary: 'Stub proposal', claims: [
          { kind: 'verified_fact', statement: item.text, citation: item.ref, quote: item.text },
        ],
      });
      if (malformedCodexLine && !exit) output += '{"type":\n';
      if (critique && !exit) {
        const review = z.object({ review: z.array(z.object({ discipline: z.string() })) }).parse(JSON.parse(inputText));
        const reviews = review.review.map(({ discipline }) => ({
          discipline, citations: [item.ref], objections: [], verdict: 'clear',
        }));
        output = JSON.stringify({ type: 'result', result: JSON.stringify({ reviews: malformedCritique ? reviews[0] : reviews }),
          is_error: false, session_id: run.labels['gogo.v2.attempt'],
          modelUsage: { [ROUTES.challenger.model]: {}, ...(extraClaudeModel ? { 'claude-opus-4-8': {} } : {}) },
          usage: { input_tokens: 12, output_tokens: 3 } });
      }
      if (omitReceipt) output = '';
    }
    if (args[0] === 'container' && args[1] === 'inspect') {
      const reference = args[2]!;
      const proxy = reference === sidecar;
      const holderRef = reference === holderId || reference === holderName;
      const helperRef = reference === helperId || reference === helperName;
      const agentRef = reference === dockerId || reference === agentName;
      if (!proxy && ((holderRef && !holderPresent) || (helperRef && !helperPresent)
          || (agentRef && !runs.has(dockerId)) || (!holderRef && !helperRef && !agentRef))) {
        return { code: 1, output: '[]', interrupted: false,
          stderr: `Error response from daemon: No such container: ${reference}` };
      }
      const holder = holderRef && holderPresent;
      const helper = helperRef && helperPresent;
      const run = agentRef ? runs.get(dockerId) : undefined;
      const mountedVolume = holder ? holderVolume : helper ? helperVolume : run?.volume;
      const labels = mountedVolume ? volumes.get(mountedVolume)?.labels : run?.labels;
      output = JSON.stringify([{ Id: holder ? holderId : helper ? helperId : dockerId, Image: image,
        Name: '/' + (holder ? holderName : helper ? helperName : proxy ? sidecar : agentName),
        Config: { Entrypoint: holder || helper ? ['node'] : fixtureEntrypoint,
          Cmd: proxy ? ['proxy',provider] : holder
          ? ['--disable-warning=ExperimentalWarning', '--experimental-strip-types', '/opt/agent/container-entry.ts', 'credential-hold']
          : helper ? ['--disable-warning=ExperimentalWarning', '--experimental-strip-types', '/opt/agent/container-entry.ts',
            'credential-write', 'provider-auth'] : run?.command,
          User: helper ? '0:0' : proxy ? undefined : '10001:10001', Env: [],
          Labels: proxy ? { 'gogo.v2.egress': provider } : { ...labels, ...(!holder && !helper && { [PRE_TURN_AUTH_LABEL]: 'v1' }) } },
        Mounts: proxy ? [{ Type: 'volume', Source: `/volumes/${sidecar}/_data`, Destination: '/run/egress', Name: sidecar,
          Driver: 'local', Mode: 'z', RW: true, Propagation: '' }]
          : holder || helper ? [{ Type: 'volume', Source: `/volumes/${mountedVolume}/_data`, Destination: '/run/turn-login', Name: mountedVolume,
            Driver: 'local', Mode: 'z', RW: helper, Propagation: '' }]
          : [{ Type: 'bind', Source: run?.tree, Destination: '/repo', Mode: '', RW: false, Propagation: 'rprivate' },
            { Type: 'volume', Source: `/volumes/${sidecar}/_data`, Destination: '/run/egress', Name: sidecar,
              Driver: 'local', Mode: 'z', RW: false, Propagation: '' },
            { Type: 'volume', Source: `/volumes/${mountedVolume}/_data`, Destination: '/run/turn-login', Name: mountedVolume,
              Driver: 'local', Mode: 'z', RW: false, Propagation: '' }],
        State: { Running: proxy || holder, ExitCode: run?.code ?? 0, OOMKilled: false },
        HostConfig: { ReadonlyRootfs: true, NetworkMode: proxy ? 'bridge' : 'none', CapDrop: ['ALL'],
          CapAdd: helper ? ['CAP_CHOWN'] : null, SecurityOpt: ['no-new-privileges:true'],
          Memory: proxy || (!holder && !helper) ? 536870912 : 0, NanoCpus: 1_000_000_000, PidsLimit: 64,
          Ulimits: [{ Name: 'nofile', Soft: 256, Hard: 256 }],
          ...(!proxy && !holder && !helper && { Tmpfs: { '/scratch': 'rw,nosuid,nodev,noexec,uid=10001,gid=10001,mode=0700,size=256m',
            '/tmp': 'rw,nosuid,nodev,noexec,size=16m' } }) } }]);
    }
    if (args[0] === 'container' && args[1] === 'ls') {
      const filter = args[args.indexOf('--filter') + 1] ?? '';
      if (holderPresent && (filter === `id=${holderId}` || filter.includes(holderName))) output = holderId;
      else if (helperPresent && (filter === `id=${helperId}` || filter.includes(helperName))) output = helperId;
      else if (runs.has(dockerId) && (filter === `id=${dockerId}` || filter.includes(agentName))) output = dockerId;
      else output = '';
    }
    if (args[0] === 'container' && args[1] === 'rm') {
      const reference = args.at(-1);
      if (reference === holderId) holderPresent = false;
      if (reference === helperId) helperPresent = false;
      if (reference === dockerId) runs.delete(dockerId);
    }
    return { code: exit, output, stderr: exit ? '401 Unauthorized' : '', interrupted: false };
  };
  return { launched, launcher: new DockerLauncher(docker, {
    image, egressImage: image, operatorHome: home, daemonId: 'fixture-daemon', egressPrefix: 'fixture-egress',
    credentialState: join(home, 'credential-state'),
    credentialBindings: {
      [canonicalDigest(gogo)]: { codex: { operatorHome: home }, claude: { operatorHome: home } },
      [canonicalDigest(productB)]: { codex: { operatorHome: home }, claude: { operatorHome: home } },
    },
  }) };
}

export async function launcherEnvironment(t: TestContext) {
  const home = await realpath(await mkdtemp(join(tmpdir(), 'g2-launcher-')));
  const root = join(home, 'snapshots');
  await mkdir(root);
  await mkdir(join(home, '.codex'));
  await writeFile(join(home, '.codex/auth.json'), '{}', { mode: 0o600 });
  await mkdir(join(home, '.claude'));
  await writeFile(join(home, '.claude/.credentials.json'), '{}', { mode: 0o600 });
  const slots = new ProviderSlots(join(home, 'slots.sqlite'));
  t.after(async () => {
    slots.close();
    await rm(home, { recursive: true, force: true });
  });
  return { home, root, slots };
}

export async function g2DatabaseCases(t: TestContext, admin: ConnectionPool, broker: ConnectionBroker, journal: DenialAuthority) {
  const bindingsA = await seedReasoningScope(admin, gogo, journal);
  const bindingsB = await seedReasoningScope(admin, productB, journal);
  const caseFixture = async (t: TestContext, bindings: typeof bindingsA, goalId: string, options?: Parameters<typeof reasoningFixture>[4]) => {
    const fixture = await reasoningFixture(admin, broker, bindings, goalId, options);
    t.after(fixture.retireClaim);
    return fixture;
  };
  const openCaseWindow = async (t: TestContext, { scope, window }: { scope: Product; window: string }, lane?: 'g3') => {
    // The database excludes overlapping windows even across products.
    await openWindow(admin, scope, window, lane);
    t.after(() => closeWindow(admin, scope, window));
  };

  const turnFor = (anchor: Anchor, generation: number): Turn => ({
    trigger: anchor.cursor, generation, incidentId: randomUUID(),
  });
  const incidentFor = (mode: Incident['mode'], generation: number, turn?: Turn): Incident => ({
    id: turn?.incidentId ?? randomUUID(), mode, generation, operation: turn ? 'inspect' : 'commit',
    reason: turn ? 'GOAL_REASONING_RECONCILIATION_REQUIRED' : 'GOAL_AUTHORITY_REVOKED',
    ...(turn ? { turn, retained: { sequence: turn.trigger.sequence, generation: turn.generation } } : {}),
    hold: false, notice: null,
  });

  for (const scenario of ['missing-revoked', 'pending-revoked', 'missing-rollback', 'pending-rollback', 'missing-live', 'pending-live'] as const) {
    await t.test('G4S4B-F-07 settlement and retry require a live reconcile grant: ' + scenario, async t => {
      const fixture = await caseFixture(t, bindingsA, 's4b-' + scenario);
      const { path, store, sequence, window, workerContext, effectPolicy } = fixture;
      const request = await fixture.begin();
      const anchor = fixture.anchor();
      const turn = turnFor(anchor, 1);
      assert.equal((await fixture.order.claim({ ...anchor, turn })).status, 'ready');
      await openCaseWindow(t, fixture);
      assert.equal(await store.reserve(path, sequence, window, request, randomUUID(), 'a'.repeat(64), turn), true);
      const pending = scenario.startsWith('pending');
      if (pending) {
        const { attempt, invocation } = request;
        await withConnection(admin, sql => sql.query(`INSERT INTO v2.delivery_attempts
          (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,invocation_id,body,lease_id,lease_epoch)
          SELECT scope_id,goal_id,plan_id,task_id,run_id,$6,$7,1,$8,$9,lease_id,epoch FROM v2.leases
          WHERE (scope_id,goal_id,plan_id,task_id,run_id)=($1,$2,$3,$4,$5)`,
        [...fixture.keys, attempt.path.planId, attempt.path.taskId, attempt.path.executionRunId, attempt.logicalActionId,
          attempt.deliveryAttemptId, invocation.invocationId, attempt]));
      }
      assert.equal(await fixture.order.holdRecovery(anchor.ref, incidentFor('readback', 2, turn)), 'held');
      const grant = await effectPolicy.grant(workerContext, { version: 1, operation: 'effect.reconcile', purpose: 'execution',
        resource: reconcileTaskResource(request.attempt.path), correlationId: scenario });
      assert.ok(grant);
      const revoke = async () => {
        const result = await withConnection(admin, sql => sql.query(`UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1
          WHERE scope_id=$1 AND grant_id=$2 AND revision=$3 AND revoke_epoch=$4`,
        [fixture.keys[0], grant.grantId, grant.revision, grant.revokeEpoch]));
        assert.equal(result.rowCount, 1);
      };
      if (scenario === 'pending-revoked') {
        const read = store.readRecoveryReceipt.bind(store);
        t.mock.method(store, 'readRecoveryReceipt', async (...args: Parameters<typeof read>) => {
          const result = await read(...args);
          await revoke();
          return result;
        });
      }
      const rollback = scenario.endsWith('rollback');
      const failure = new Error('fixture failure after writing settlement');
      if (rollback) {
        const settle = store.settleAfterReadback.bind(store);
        t.mock.method(store, 'settleAfterReadback', async (...args: Parameters<typeof settle>) => {
          await settle(...args);
          throw failure;
        });
      }
      const effects = new Effects(broker, fixture.resolve, fixture.resolvePlanDigests, effectPolicy);
      const recovery = reconcileReasoning(effects, store, path, request, async () => {
        if (scenario === 'missing-revoked') await revoke();
        return evidence;
      });
      const [result] = await Promise.allSettled([recovery]);
      const live = scenario.endsWith('live');
      const keys = [fixture.keys[0], request.invocation.invocationId];
      await withConnection(admin, async sql => {
        assert.deepEqual((await sql.query('SELECT kind FROM v2.usage_ledger WHERE scope_id=$1 AND invocation_id=$2 ORDER BY kind',
          keys)).rows, live ? [{ kind: 'reservation' }, { kind: 'settlement' }] : [{ kind: 'reservation' }]);
        assert.equal((await sql.query(`SELECT 1 FROM v2.reasoning_turns WHERE scope_id=$1 AND invocation_id=$2 AND stage='retryable'`,
          keys)).rowCount, live ? 1 : 0);
      });
      assert.deepEqual((await fixture.dbState(request.attempt.deliveryAttemptId)).statuses, live && pending ? ['unknown', 'absent'] : []);
      if (live) assert.deepEqual(result, { status: 'fulfilled', value: 'absent' });
      else if (rollback) assert.deepEqual(result, { status: 'rejected', reason: failure });
      else await assertPolicyDenial(admin, recovery, 'grant_invalid_or_expired');
    });
  }

  await t.test('DisposedClaimCannotDeferFinishOrStartReplacement', async t => {
    const fixture = await caseFixture(t, bindingsA, 'r48-disposed-claim');
    const request = await fixture.begin();
    await openCaseWindow(t, fixture);
    const anchor = fixture.anchor();
    const turn = turnFor(anchor, 1);
    const old = { ...anchor, trigger: turn.trigger, turn };
    assert.equal((await fixture.order.claim(old)).status, 'ready');
    const incident = incidentFor('hard', 2, turn);
    assert.equal(await fixture.order.holdRecovery(anchor.ref, incident), 'held');
    const notice = await fixture.order.recordRecovery(anchor.ref, incident);
    assert.equal(notice.kind, 'recorded');
    if (notice.kind !== 'recorded') return;
    await fixture.execute({ ...fields(fixture.path, 'dispose', notice.sequence), kind: 'goal_control',
      control: { kind: 'resume_blocked', blockId: incident.id, evidence } });
    assert.equal(await fixture.order.lookupRecovery(anchor.ref, incident), notice.sequence + 1);
    await fixture.project();
    const replacement = { ...turn, generation: 3, incidentId: randomUUID() };
    const current = { ...fixture.anchor(), trigger: turn.trigger, turn: replacement };
    assert.equal((await fixture.order.claim(current)).status, 'ready');
    assert.equal(await fixture.order.defer(old), 'superseded');
    assert.equal(await fixture.order.finish(old, fixture.path, { kind: 'reasoned', checkpoint: evidence, wait: null }), 'superseded');
    await assert.rejects(fixture.store.reserve(fixture.path, fixture.sequence, fixture.window, request, randomUUID(), 'a'.repeat(64), turn),
      /stale_reasoning_claim/);
    for (const stale of [turn, undefined]) {
      await assert.rejects(fixture.store.retryable(fixture.path, fixture.sequence, request, stale), /stale_reasoning_claim/);
    }
    const nonce = randomUUID();
    const digest = 'b'.repeat(64);
    assert.equal(await fixture.store.reserve(fixture.path, fixture.sequence, fixture.window, request, nonce, digest, replacement), true);
    const effects = new Effects(broker, async (...args) => ({ ...await fixture.resolve(...args),
      reasoning: await fixture.store.authorizeStart(fixture.path, fixture.sequence, fixture.window, request, digest, nonce, args[4], turn),
    }), () => Promise.resolve({ effectiveConfigDigest: 'a'.repeat(64), grantSnapshotDigest: 'a'.repeat(64), budgetPolicyDigest: 'a'.repeat(64) }), fixture.effectPolicy);
    const invoke = t.mock.fn(() => assert.fail('disposed claim invoked the replacement'));
    await assertPolicyDenial(admin, effects.dispatch(fixture.workerContext, request.intent, request.attempt, request.args,
      invoke, { prePlan: fixture.prePlan }), 'stale_reasoning_claim');
    assert.equal(invoke.mock.callCount(), 0);
    const claim = await withConnection(admin, sql => sql.query(`SELECT status,claim_generation::integer AS generation
      FROM v2.reasoning_segments WHERE scope_id=$1 AND goal_id=$2`, fixture.keys));
    assert.deepEqual(claim.rows, [{ status: 'running', generation: replacement.generation }]);
    assert.deepEqual(await fixture.dbState(request.attempt.deliveryAttemptId), { start: undefined, statuses: [] });
  });

  await t.test('ApprovedReasoningStartRejectsStaleTriggerAndGeneration', async t => {
    for (const stale of ['trigger', 'generation'] as const) {
      const fixture = await caseFixture(t, bindingsA, `r48-approved-${stale}`, { approved: true });
      const request = await fixture.begin();
      await openWindow(admin, fixture.scope, fixture.window);
      try {
        const anchor = fixture.anchor();
        const turn = turnFor(anchor, 2);
        const proof = stale === 'trigger' ? { ...turn, trigger: { ...turn.trigger, sequence: turn.trigger.sequence - 1 } }
          : { ...turn, generation: 1 };
        assert.equal((await fixture.order.claim({ ...anchor, trigger: turn.trigger, turn })).status, 'ready');
        const nonce = randomUUID();
        const digest = 'b'.repeat(64);
        assert.equal(await fixture.store.reserve(fixture.path, fixture.sequence, fixture.window, request, nonce, digest, turn), true);
        const snapshot = { ...fixture.snapshot, reasoningTrigger: turn.trigger, recovery: { kind: 'Active' as const, turn: proof, generation: proof.generation, parkGeneration: 0 } };
        const check = t.mock.fn((...args: Parameters<typeof allowsWorkflowDispatch> extends [unknown, ...infer T] ? T : never) =>
          Promise.resolve(allowsWorkflowDispatch(snapshot, ...args)));
        const effects = new Effects(broker, async (...args) => ({ ...await fixture.resolve(...args),
          reasoning: await fixture.store.authorizeStart(fixture.path, fixture.sequence, fixture.window, request, digest, nonce, args[4], turn),
        }), fixture.resolvePlanDigests, fixture.effectPolicy, check);
        const invoke = t.mock.fn(() => assert.fail('stale proof invoked the provider'));
        await assert.rejects(effects.dispatch(fixture.workerContext, request.intent, request.attempt, request.args, invoke, { prePlan: fixture.prePlan }), /workflow_recovery_required/);
        assert.equal(check.mock.callCount(), 1);
        assert.deepEqual(check.mock.calls[0]?.arguments, [anchor.ref, 'approved_reasoning', turn]);
        assert.equal(invoke.mock.callCount(), 0);
        assert.deepEqual(await fixture.dbState(request.attempt.deliveryAttemptId), { start: false, statuses: [] });
      } finally {
        await closeWindow(admin, fixture.scope, fixture.window);
        await withConnection(admin, sql => sql.query(`UPDATE v2.reasoning_segments SET status='reconciled'
          WHERE scope_id=$1 AND goal_id=$2`, fixture.keys));
      }
    }
  });

  await t.test('OpenRouterNoticeKeepsItsProvider', async t => {
    // P2: an OpenRouter route's durable notice is stored and delivered as openrouter, not codex.
    const fixture = await caseFixture(t, bindingsA, 'p2-openrouter-notice');
    const request = await fixture.begin();
    await fixture.store.notice(fixture.path, fixture.sequence, request.attempt.deliveryAttemptId, 'openrouter', 'provider_unavailable');
    const delivered: string[] = [];
    assert.equal(await fixture.store.deliverNotice(fixture.path, event => {
      delivered.push(event.provider);
      return Promise.resolve();
    }), true);
    assert.deepEqual(delivered, ['openrouter']);
  });

  await t.test('LauncherFirstDiesBeforeAckControlDeliversSameId', async t => {
    for (const launcherFirst of [true, false]) {
      const fixture = await caseFixture(t, bindingsA, launcherFirst ? 'r48-launcher-first' : 'r48-control-first');
      const request = await fixture.begin();
      const anchor = fixture.anchor();
      const turn = turnFor(anchor, 1);
      const incident = incidentFor('readback', 2, turn);
      assert.equal((await fixture.order.claim({ ...anchor, turn })).status, 'ready');
      const launcher = () => fixture.store.notice(fixture.path, fixture.sequence, request.attempt.deliveryAttemptId,
        'codex', 'reconciliation_required', undefined, turn.incidentId);
      if (launcherFirst) await launcher();
      assert.equal(await fixture.order.holdRecovery(anchor.ref, incident), 'held');
      const recorded = await fixture.order.recordRecovery(anchor.ref, incident);
      assert.equal(recorded.kind, 'recorded');
      if (recorded.kind !== 'recorded') continue;
      if (!launcherFirst) await launcher();
      const audit = await withConnection(admin, sql => sql.query(`SELECT event_id,delivery_channel,recovery_notice_event_id
        FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND (recovery_incident=$3 OR recovery_notice_event_id IS NOT NULL)
        ORDER BY sequence`, [...fixture.keys, incident.id]));
      assert.equal(audit.rows.length, 2);
      assert.deepEqual(audit.rows[0], { event_id: recorded.eventId, delivery_channel: 'workflow-notice', recovery_notice_event_id: null });
      assert.equal(audit.rows[1]?.recovery_notice_event_id, recorded.eventId);
      const received = new Set<string>();
      const sent: string[] = [];
      const accept = (id: string) => { sent.push(id); received.add(id); };
      await assert.rejects(fixture.order.deliverNotice(fixture.path, ({ eventId }) => {
        accept(eventId);
        return Promise.reject(new Error('lost ACK'));
      }), /lost ACK/);
      assert.equal(await fixture.order.deliverNotice(fixture.path, ({ eventId }) => {
        accept(eventId);
        return Promise.resolve();
      }), true);
      assert.deepEqual(sent, [recorded.eventId, recorded.eventId]);
      assert.deepEqual([...received], [recorded.eventId]);
      assert.equal(await fixture.order.deliverNotice(fixture.path, () => assert.fail('acked notice redelivered')), false);
      const ack = await withConnection(admin, sql => sql.query(`SELECT delivered_at IS NOT NULL AS acked FROM v2.outbox
        WHERE scope_id=$1 AND goal_id=$2 AND event_id=$3`, [...fixture.keys, recorded.eventId]));
      assert.deepEqual(ack.rows, [{ acked: true }]);
      await withConnection(admin, sql => sql.query(`UPDATE v2.reasoning_segments SET status='reconciled'
        WHERE scope_id=$1 AND goal_id=$2`, fixture.keys));
    }
  });

  await t.test('DuplicateRedriveAndOldHoldCannotRearmRecovery', async t => {
    const fixture = await caseFixture(t, bindingsA, 'r48-old-hold');
    await fixture.execute(fixture.create);
    await fixture.project();
    const ref = fixture.anchor().ref;
    const first = incidentFor('hard', 1);
    const second = incidentFor('hard', 2);
    for (const incident of [first, second]) {
      assert.equal(await fixture.order.holdRecovery(ref, incident), 'held');
      const record = await fixture.order.recordRecovery(ref, incident);
      if (record.kind !== 'recorded') assert.fail('missing notice receipt');
      await fixture.execute({ ...fields(fixture.path, `dispose-${incident.generation}`, record.sequence), kind: 'goal_control',
        control: { kind: 'resume_blocked', blockId: incident.id, evidence } });
      assert.equal(await fixture.order.lookupRecovery(ref, incident), record.sequence + 1);
      await fixture.project();
      assert.equal(await fixture.order.holdRecovery(ref, incident), 'stale');
      assert.deepEqual(await fixture.order.recordRecovery(ref, incident), record);
    }
    assert.equal(await fixture.order.holdRecovery(ref, first), 'stale');
    assert.deepEqual(await fixture.order.poll(fixture.anchor()), { kind: 'idle' });
    const rows = await withConnection(admin, sql => sql.query(`SELECT workflow_fenced,recovery_generation::integer AS generation
      FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2`, fixture.keys));
    assert.deepEqual(rows.rows, [{ workflow_fenced: false, generation: 2 }]);
  });

  await t.test('legacy block adoption preserves an already committed disposition and its Owner event ID', async t => {
    const fixture = await caseFixture(t, bindingsA, 'r48-adopt-disposed');
    await fixture.execute(fixture.create);
    await fixture.project();
    const { ref, cursor } = fixture.anchor();
    const legacy = { id: randomUUID(), reason: 'GOAL_SCHEMA_MISMATCH' } as const;
    assert.equal(await fixture.order.block(ref, legacy), 'recorded');
    const original = canonicalDigest({ path: fixture.path, block: legacy });
    const disposition = await fixture.execute({ ...fields(fixture.path, 'dispose-legacy', cursor.sequence + 1),
      kind: 'goal_control', control: { kind: 'resume_blocked', blockId: legacy.id, evidence } });
    const promoted = { ...incidentFor('hard', 1), ...legacy, legacyReceipt: true } as const;
    assert.equal(await fixture.order.holdRecovery(ref, promoted), 'held');
    assert.deepEqual(await fixture.order.recordRecovery(ref, promoted),
      { kind: 'recorded', eventId: original, sequence: cursor.sequence + 1 });
    assert.equal(await fixture.order.lookupRecovery(ref, promoted), disposition.sequence);
    await fixture.project();
    assert.equal(fixture.snapshot.cursor.sequence, disposition.sequence);
    const notices = await withConnection(admin, sql => sql.query(
      "SELECT event_id FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND delivery_channel='workflow-notice'", fixture.keys));
    assert.deepEqual(notices.rows, [{ event_id: original }]);
  });

  await t.test('marked claim inspection seals late claimants and replays the sealed generation', async t => {
    for (const claimFirst of [true, false]) {
      const fixture = await caseFixture(t, bindingsA, 'r48-seal-' + String(claimFirst));
      await fixture.begin();
      const anchor = fixture.anchor();
      const turn = turnFor(anchor, 1);
      const input = { ...anchor, turn };
      const holder = { sequence: anchor.cursor.sequence, generation: turn.generation };
      if (claimFirst) {
        assert.equal((await fixture.order.claim(input)).status, 'ready');
        assert.deepEqual(await fixture.order.inspectTurn(anchor, turn, true), { kind: 'readback', retained: holder });
        assert.equal(await fixture.order.defer(input), 'queued');
      }
      for (let delivery = 0; delivery < 2; delivery++) {
        assert.deepEqual(await fixture.order.inspectTurn(anchor, turn, true), { kind: 'unclaimed' });
        assert.equal((await fixture.order.claim(input)).status, 'superseded');
      }
      const incident = incidentFor('hard', 2, turn);
      assert.equal(await fixture.order.holdRecovery(anchor.ref, incident), 'held');
      const receipt = await fixture.order.recordRecovery(anchor.ref, incident);
      assert.equal(receipt.kind, 'recorded');
      assert.deepEqual(await fixture.order.recordRecovery(anchor.ref, incident), receipt);
      const attempts = await withConnection(admin, sql => sql.query(
        'SELECT started_at FROM v2.delivery_attempts WHERE scope_id=$1 AND goal_id=$2', fixture.keys));
      assert.deepEqual(attempts.rows, []);
    }
  });

  await t.test('StallSurvivesUsageCommitRace', async t => {
    const fixture = await caseFixture(t, bindingsA, 'r48-stall-usage');
    await fixture.begin();
    const anchor = fixture.anchor();
    const turn = turnFor(anchor, 1);
    assert.equal((await fixture.order.claim({ ...anchor, turn })).status, 'ready');
    const inspected = await fixture.order.inspectTurn(anchor, turn, true);
    assert.deepEqual(inspected, { kind: 'readback', retained: { sequence: turn.trigger.sequence, generation: turn.generation } });
    const incident = incidentFor('readback', 2, turn);
    assert.equal(await fixture.order.holdRecovery(anchor.ref, incident), 'held');
    const usage = await fixture.appendPlanningUsage(fixture.sequence);
    const record = await fixture.order.recordRecovery(anchor.ref, incident);
    if (record.kind !== 'recorded') assert.fail('missing readback notice');
    assert.equal(record.sequence, usage.sequence + 1);
    await fixture.project();
    assert.equal(fixture.snapshot.cursor.sequence, record.sequence);
    assert.equal(fixture.snapshot.phase, 'paused');
    const notices = await withConnection(admin, sql => sql.query(`SELECT event_id FROM v2.outbox
      WHERE scope_id=$1 AND goal_id=$2 AND delivery_channel='workflow-notice'`, fixture.keys));
    assert.deepEqual(notices.rows, [{ event_id: record.eventId }]);
  });

  await t.test('Result-receipt replay projects the matching reasoning completion once', async t => {
    const fixture = await caseFixture(t, bindingsA, 'r48-result-receipt');
    await fixture.begin();
    const anchor = fixture.anchor();
    const turn = turnFor(anchor, 1);
    const input = { ...anchor, turn };
    assert.equal((await fixture.order.claim(input)).status, 'ready');
    const result = { kind: 'reasoned', checkpoint: evidence, wait: null } as const;
    assert.equal(await fixture.order.finish(input, fixture.path, result), 'complete');
    assert.deepEqual(await fixture.order.inspectTurn(anchor, turn, true), { kind: 'completed', sequence: anchor.cursor.sequence + 1 });
    assert.equal(await fixture.order.finish(input, fixture.path, result), 'superseded');
    await fixture.project();
    assert.equal(fixture.snapshot.phase, 'planning');
    assert.equal(fixture.snapshot.cursor.sequence, anchor.cursor.sequence + 1);
    const rows = await withConnection(admin, sql => sql.query(`SELECT delivery_channel,workflow_control->>'kind' AS control
      FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND sequence>$3`, [...fixture.keys, anchor.cursor.sequence]));
    assert.deepEqual(rows.rows, [{ delivery_channel: 'events', control: 'reasoned' }]);
  });

  await t.test('DueTimerMissingSourceParks', async t => {
    const fixture = await caseFixture(t, bindingsA, 'r48-missing-timer-source');
    await fixture.begin();
    const input = fixture.anchor();
    const turn = turnFor(input, 1);
    const deadline = new Date(Date.now() - 1000).toISOString();
    assert.equal((await fixture.order.claim({ ...input, turn })).status, 'ready');
    assert.equal(await fixture.order.finish({ ...input, turn }, fixture.path, {
      kind: 'reasoned', checkpoint: evidence, wait: { kind: 'question', reference: evidence, epoch: fixture.sequence, deadline },
    }), 'complete');
    await fixture.project();
    assert.equal(fixture.snapshot.phase, 'waiting_input');
    const wait = fixture.snapshot.wait ?? assert.fail('missing ordered deadline');
    const sourceSequence = fixture.snapshot.cursor.sequence;
    await fixture.appendPlanningUsage(sourceSequence);
    await fixture.project();
    await withConnection(admin, sql => sql.query(`UPDATE v2.outbox SET workflow_control=NULL
      WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3`, [...fixture.keys, sourceSequence]));
    assert.deepEqual(await fixture.order.recoveryTimer(fixture.anchor(), wait), { kind: 'integrity_failure' });
    const restore = { ...incidentFor('restore', 2), reason: 'GOAL_RESTORE_DIVERGENCE' as const };
    assert.equal(await fixture.order.holdRecovery(fixture.anchor().ref, restore), 'held');
    const receipt = await fixture.order.recordRecovery(fixture.anchor().ref, restore);
    if (receipt.kind !== 'recorded') assert.fail('missing restore incident event');
    await assert.rejects(fixture.execute({ ...fields(fixture.path, 'unsafe-resume', receipt.sequence), kind: 'goal_control',
      control: { kind: 'resume_blocked', blockId: restore.id, evidence } }), /workflow_block_mismatch/);
    assert.deepEqual(await fixture.order.poll(fixture.anchor()), { kind: 'fenced' });
  });

  async function waitForGoalLock(sql: Sql, minimum: number) {
    const deadline = Date.now() + 2000;
    while (Date.now() < deadline) {
      await sql.query('SELECT pg_stat_clear_snapshot()');
      const locked = await sql.query(`SELECT COUNT(*)::integer AS waiting FROM pg_stat_activity
        WHERE wait_event_type='Lock' AND query LIKE 'SELECT * FROM v2.goal_heads WHERE scope_id=%FOR UPDATE'`);
      if (Number(locked.rows[0]?.waiting) >= minimum) return;
      await delay(20);
    }
    assert.fail('expected a competing transaction to wait for the Goal lock');
  }

  for (const holdFirst of [true, false]) {
    await t.test(holdFirst ? 'Goal hold wins the final start lock' : 'Durable start wins the Goal hold lock', async t => {
      const fixture = await caseFixture(t, bindingsA, holdFirst ? 'r48-hold-first' : 'r48-start-first');
      const request = await fixture.begin();
      await openCaseWindow(t, fixture);
      const anchor = fixture.anchor();
      const turn = turnFor(anchor, 1);
      assert.equal((await fixture.order.claim({ ...anchor, turn })).status, 'ready');
      const nonce = randomUUID();
      const proof = 'a'.repeat(64);
      assert.equal(await fixture.store.reserve(fixture.path, fixture.sequence, fixture.window, request, nonce, proof, turn), true);
      const incident = incidentFor('hard', 2, turn);
      const checked = latch();
      const unlocked = latch();
      const entered = latch();
      const check = t.mock.fn(async () => {
        checked.open();
        await unlocked.pending;
        return true;
      });
      const effects = new Effects(broker, async (...args) => ({ ...await fixture.resolve(...args),
        reasoning: await fixture.store.authorizeStart(fixture.path, fixture.sequence, fixture.window, request, proof, nonce, args[4], turn),
      }), () => Promise.resolve({ effectiveConfigDigest: proof, grantSnapshotDigest: proof, budgetPolicyDigest: proof }), fixture.effectPolicy, check);
      const invoke = t.mock.fn(async () => {
        assert.equal((await fixture.dbState(request.attempt.deliveryAttemptId)).start, true);
        entered.open();
        return { kind: 'response_lost' as const };
      });
      if (holdFirst) {
        const dispatch = () => effects.dispatch(fixture.workerContext, request.intent, request.attempt, request.args, invoke, { prePlan: fixture.prePlan });
        const racing = await withConnection(admin, client => transaction(client, async sql => {
          await sql.query('SELECT 1 FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2 FOR UPDATE', fixture.keys);
          const holding = fixture.order.holdRecovery(anchor.ref, incident);
          await waitForGoalLock(sql, 1);
          const launched = assertPolicyDenial(admin, dispatch(), 'workflow_recovery_required');
          await waitForGoalLock(sql, 2);
          return { holding, launched };
        }));
        assert.equal(await racing.holding, 'held');
        await racing.launched;
        assert.equal(check.mock.callCount(), 0);
        assert.equal(invoke.mock.callCount(), 0);
        assert.equal((await fixture.dbState(request.attempt.deliveryAttemptId)).start, undefined);
      } else {
        const dispatched = effects.dispatch(fixture.workerContext, request.intent, request.attempt, request.args, invoke, { prePlan: fixture.prePlan });
        try {
          await Promise.race([checked.pending, dispatched.then(() => assert.fail('start bypassed live check'))]);
          const holding = fixture.order.holdRecovery(anchor.ref, incident);
          await withConnection(admin, sql => waitForGoalLock(sql, 1));
          unlocked.open();
          await Promise.race([entered.pending, dispatched.then(() => assert.fail('start never invoked'))]);
          assert.equal(await holding, 'held');
          await dispatched.catch(() => undefined);
          assert.equal(invoke.mock.callCount(), 1);
          assert.equal((await fixture.dbState(request.attempt.deliveryAttemptId)).start, true);
        } finally { unlocked.open(); }
      }
      const record = await fixture.order.recordRecovery(anchor.ref, incident);
      assert.equal(record.kind, 'recorded');
      const retained = await withConnection(admin, sql => sql.query(`SELECT status FROM v2.reasoning_segments
        WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3`, [...fixture.keys, fixture.sequence]));
      assert.deepEqual(retained.rows, [{ status: 'running' }]);
    });
  }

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

  await t.test('marked reasoning defers a V1-held slot without spending a provider attempt', async t => {
    const { home, root, slots } = await launcherEnvironment(t);
    const fixture = await caseFixture(t, bindingsA, 'r48-v1-reserve');
    const request = await fixture.begin();
    const anchor = fixture.anchor();
    const turn = turnFor(anchor, 1);
    const { launcher, launched } = launcherFixture(home, () => assert.fail('V1 permit unavailable'));
    const run = await fixture.runtime(launcher, slots, root, { v1Permit: () => Promise.resolve(null) });
    assert.equal(await fixture.run(run, { ...anchor, turn }), 'deferred');
    assert.deepEqual(launched, []);
    assert.deepEqual(await fixture.dbState(request.attempt.deliveryAttemptId), { start: undefined, statuses: [] });
    const rows = await withConnection(admin, sql => sql.query(`SELECT delivery_channel,n.code FROM v2.outbox o
      LEFT JOIN v2.reasoning_notices n USING(scope_id,goal_id,event_id)
      WHERE o.scope_id=$1 AND o.goal_id=$2 AND delivery_channel IN ('workflow-notice','reasoning-notice')`, fixture.keys));
    assert.deepEqual(rows.rows, [{ delivery_channel: 'reasoning-notice', code: 'v1_reserved' }]);
  });

  await t.test('G2-09 unavailable CLI stays queued and an unacknowledged notice is redelivered with its original ID', async t => {
    const { home, root, slots } = await launcherEnvironment(t);
    const fixture = await caseFixture(t, bindingsA, 'g2-unavailable', { approved: true });
    const turn = await fixture.begin();
    await openCaseWindow(t, fixture);
    const notifications: string[] = [];
    let exitCode = PRE_TURN_AUTH_EXIT;
    const unavailable = launcherFixture(home, () => Promise.resolve(exitCode));
    const run = await fixture.runtime(unavailable.launcher, slots, root, { notify(event) {
      assert.equal(event.code, 'provider_unavailable');
      assert.deepEqual(event.failure, { class: 'auth', exitCode: PRE_TURN_AUTH_EXIT, stderrTail: 'authentication rejected' });
      notifications.push(event.eventId);
      return notifications.length === 1 ? Promise.reject(new Error('stub send failed')) : Promise.resolve();
    } });
    const trigger = fixture.anchor().cursor;
    const first = turnFor(fixture.anchor(), 1);
    const next = { ...first, generation: 2, incidentId: randomUUID() };
    fixture.snapshot.reasoningTrigger = trigger;
    fixture.snapshot.recovery = { kind: 'Active', generation: 1, parkGeneration: 0, turn: first };
    assert.equal(await fixture.run(run, { ...fixture.anchor(), trigger, turn: first }), 'deferred');
    fixture.snapshot.recovery = { ...fixture.snapshot.recovery, generation: 2, turn: next };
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
    assert.equal(await fixture.run(run, { ...fixture.anchor(), trigger, turn: next }), 'queued');
    assert.deepEqual(notifications, [notifications[0], notifications[0]]);
    const notices = await withConnection(admin, sql => sql.query(`SELECT delivered_at IS NOT NULL AS delivered FROM v2.outbox
      WHERE (scope_id,goal_id)=($1,$2) AND delivery_channel='reasoning-notice'`, fixture.keys));
    assert.deepEqual(notices.rows, [{ delivered: true }]);
    const actionable = await withConnection(admin, sql => sql.query(
      "SELECT event_id FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND delivery_channel='workflow-notice'", fixture.keys));
    assert.deepEqual(actionable.rows, []);
    assert.equal(unavailable.launched.length, 1, 'the settled invocation must not replay');
    const replacement = await fixture.bindTurn(1);
    exitCode = 0;
    assert.equal(await fixture.run(await fixture.runtime(unavailable.launcher, slots, root), { ...fixture.anchor(), trigger, turn: next }), 'complete');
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

  for (const change of ['revoked','expired','provider-bill'] as const) {
    await t.test(`G2-12 ${change} evidence denies output but permits receipt settlement and #43 readback`, async t => {
      const { home, root, slots } = await launcherEnvironment(t);
      const paid = change === 'provider-bill';
      const goalId = 'g2-readback-' + change;
      const fixture = await caseFixture(t, bindingsA, goalId, { investigator: paid });
      const turn = await fixture.begin();
      await openCaseWindow(t, fixture, paid ? 'g3' : undefined);
      const observe = fixture.store.observe.bind(fixture.store);
      let digest: string | undefined;
      t.mock.method(fixture.store, 'observe', async (...args: Parameters<typeof observe>) => {
        await observe(...args);
        digest = canonicalDigest(args[3]);
        throw new Error('fixture lost dispatch acknowledgement');
      });
      t.mock.method(fixture.store, 'settle', () => Promise.reject(new Error('fixture worker exited before settlement')));
      const { launcher, launched } = launcherFixture(home, () => Promise.resolve(0));
      const text = proofText(goalId);
      const apiTurn = openRouterTurn('fixture-key', () => Promise.resolve(Response.json({
        id: 'readback-provider-event', model: ROUTES.investigator.model, usage: { prompt_tokens: 13504, cost: 0.00042 },
        choices: [{ message: { content: JSON.stringify({ kind: 'proposal', summary: 'Read the supplied evidence',
          citations: [fixture.input.ref], claims: [{ kind: 'verified_fact', statement: text, citation: fixture.input.ref, quote: text }],
        }) } }],
      })));
      await assert.rejects(fixture.run(await fixture.runtime(launcher, slots, root, paid ? { apiTurn } : {})), /Goal activity unavailable/);
      assert.deepEqual(await fixture.dbState(turn.attempt.deliveryAttemptId), { start: true, statuses: ['unknown'] });
      assert.ok(digest);
      const brain = turn.args.input.brain;
      await withConnection(admin, sql => change === 'revoked'
        ? sql.query('DELETE FROM v2.source_acl WHERE scope_id=$1 AND brain_id=$2', [fixture.keys[0], brain])
        : sql.query("UPDATE v2.documents SET expires_at=clock_timestamp()-interval '1 second' WHERE scope_id=$1 AND brain_id=$2",
          [fixture.keys[0], brain]));
      await assert.rejects(fixture.store.readObserved(fixture.path, turn));
      const effects = new Effects(broker, fixture.resolve, () => Promise.reject(new Error('unexpected authorization')), fixture.effectPolicy);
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
        if (paid) {
          assert.equal(settled.outcome, 'succeeded');
          assert.partialDeepStrictEqual(settled.cost, { kind: 'provider_billed', amount: '0.00042', sourceId: 'readback-provider-event' });
        }
      });
      assert.equal(launched.length, paid ? 0 : 1);
      await withConnection(admin, sql => sql.query(`UPDATE v2.reasoning_turns SET body=jsonb_set(body,'{digest}',to_jsonb(repeat('f',64)))
        WHERE (scope_id,goal_id,stage,invocation_id)=($1,$2,'readback',$3)`, [...fixture.keys, turn.invocation.invocationId]));
      await assert.rejects(fixture.store.readRecoveryReceipt(fixture.path, fixture.sequence, turn.invocation.invocationId));
    });
  }
}
