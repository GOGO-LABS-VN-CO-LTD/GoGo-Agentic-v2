import { EvidenceRefSchema } from '../../src/contracts/scope.ts';
import { providerVerifiedModel } from '../../src/contracts/cli.ts';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdir, readFile, realpath, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout } from 'node:timers/promises';
import { Client } from '@temporalio/client';
import { NativeConnection } from '@temporalio/worker';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { PlanVersion } from '../../src/contracts/domain.ts';
import type { Brain, Document, Source } from '../../src/contracts/expansion.ts';
import { UsageLedgerRecordSchema } from '../../src/contracts/usage.ts';
import { dockerClient, DockerLauncher } from '../../src/launcher/docker.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { ArtifactEvidenceReader } from '../../src/context/artifacts.ts';
import { ContextCollector, registeredEvidence } from '../../src/context/collection.ts';
import { createReasoningActivity } from '../../src/reasoning/activity.ts';
import { launcherTool, ROUTES } from '../../src/reasoning/routes.ts';
import { LaunchArguments, parseTurn, ReasoningStore } from '../../src/reasoning/store.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { Commands, goalKey, workflowKey } from '../../src/persistence/commands.ts';
import { postgresPool, scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { GoalIngress } from '../../src/temporal/ingress.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { createGoalWorker } from '../../src/temporal/worker.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { STATE_QUERY } from '../../src/temporal/workflows/protocol.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { callback, critic, decisionAuthority, effectAuthority, epoch, gogo, grantAuthority, hash,
  ownerGrant, planAuthority, planningMetadata, tool, worker, workerGrant } from '../contracts/fixtures.ts';
import { fixtureReview, seedPlanCritique } from '../fixtures/critique.ts';
import { provision, storeGrant } from './pg-fixture.ts';
import { approvalPath as path, dependencies, environmentId, fields, goalFor, namespace,
  ownerContext, scanHistory, seedFixture, workerContext } from './temporal-fixture.ts';
import { withTopology } from './temporal-topology.ts';

const realConfig = z.object({
  V2_REAL_NODE: z.literal('one-go-go-read-only-node'),
  V2_REAL_REPO: z.string().min(1),
  V2_REAL_AGENT_IMAGE: z.string().min(1),
  V2_REAL_EGRESS_IMAGE: z.string().min(1),
  V2_REAL_STATE: z.string().min(1),
  V2_REAL_V1_PERMIT: z.string().min(1),
  V2_DOCKER: z.string().min(1),
  V2_DOCKER_HOST: z.string().startsWith('unix:///'),
});
const permitSchema = z.strictObject({
  window: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,49}$/),
  expiresAt: z.iso.datetime(), sampleAt: z.iso.datetime(), exclusiveCodexWindow: z.literal(true),
  v1Receipt: z.string().regex(/^[a-zA-Z0-9._-]{1,100}$/),
  baseline: z.strictObject({ cpuCores: z.number().nonnegative(), memoryBytes: z.int().nonnegative(),
    swapBytes: z.int().nonnegative(), diskFreeBytes: z.int().positive(), queueMs: z.int().nonnegative(),
    startMs: z.int().nonnegative(), pollGapMs: z.int().nonnegative() }),
  measurement: z.strictObject({ cpuHeadroom: z.number(), freeMemoryBytes: z.int(), swapGrowthBytes: z.int(),
    diskFreeBytes: z.int(), queueMs: z.int(), startMs: z.int(), pollGapMs: z.int() }),
  limits: z.strictObject({ cpuReserve: z.number().positive(), memoryReserveBytes: z.int().positive(),
    diskFreeFloorBytes: z.int().positive(), queueCeilingMs: z.int().positive(), startCeilingMs: z.int().positive(),
    pollCeilingMs: z.int().positive() }),
});

async function hostPermit(file: string) {
  const sample = permitSchema.parse(JSON.parse(await readFile(file, 'utf8')));
  const { measurement: m, limits: l } = sample;
  const age = Date.now() - Date.parse(sample.sampleAt);
  assert.ok(age >= 0 && age < 30_000 && Date.now() < Date.parse(sample.expiresAt), 'missing current V1 measurement');
  assert.ok(m.cpuHeadroom > l.cpuReserve && m.freeMemoryBytes > l.memoryReserveBytes
    && m.diskFreeBytes > l.diskFreeFloorBytes && m.swapGrowthBytes <= 0 && m.queueMs < l.queueCeilingMs
    && m.startMs < l.startCeilingMs && m.pollGapMs < l.pollCeilingMs, 'V1 stop threshold reached');
  return sample;
}

const future = '2999-01-01T00:00:00Z';
const early = '2026-01-01T00:00:00Z';
const route = ROUTES.investigator;
const identity = { provider: route.provider, model: route.model, family: route.family };
const liveOwnerGrant = { ...ownerGrant, kind: 'direct', expiresAt: future } as const;
const launcherPin = launcherTool(route.provider);
const manifest = { ...tool, manifestId: launcherPin.manifestId, manifestVersion: launcherPin.manifestVersion,
  capability: { ...tool.capability, capabilityId: launcherPin.capabilityId, purpose: launcherPin.purpose,
    resource: { scope: gogo, kind: 'tool' as const, resourceId: launcherPin.manifestId } },
  destination: launcherPin.destination, argumentSchemaVersion: launcherPin.argumentSchemaVersion, approvalClass: 'read_only' as const };
const liveToolGrant = { ...workerGrant, capability: manifest.capability, kind: 'direct', expiresAt: future } as const;
const grants = { ...grantAuthority([liveOwnerGrant, liveToolGrant]), denyWatermark: 0, replayedDenyWatermark: 0 };
const digests = { effectiveConfigDigest: hash, grantSnapshotDigest: hash, budgetPolicyDigest: hash };

async function seedEvidence(admin: ConnectionPool, content: Buffer, commit: string, encryption: ArtifactEncryption) {
  const brain: Brain = { version: 1, kind: 'product', scope: gogo, brainId: 'gogo-sample',
    ownerPrincipalId: worker.principalId, keyId: 'sample-key' };
  const ref = { evidenceId: 'sample-readme', revision: 1, digest: sha256(content) };
  const source: Source = { version: 1, scope: gogo, brainId: brain.brainId, sourceId: 'repo-readme', sourceRevision: commit,
    aclRevision: 1, collectorPrincipalId: worker.principalId, observedAt: early, digest: ref.digest };
  const doc: Document = { version: 1, scope: gogo, brainId: brain.brainId, documentId: 'readme', classification: 'private',
    digest: ref.digest, source, freshUntil: future };
  await provision(admin, async sql => {
    const keys = [scopeKey(gogo), brain.brainId];
    await sql.query(`UPDATE v2.memberships SET purposes=ARRAY['command','jobs','dispatch','reason-export','reason-read'],
      privileges=ARRAY['read','export','goal_read','command','jobs','dispatch','finance']
      WHERE scope_id=$1 AND principal_id=$2`, [keys[0], worker.principalId]);
    await sql.query('INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)',
      [...keys, brain.ownerPrincipalId, brain.keyId, brain]);
    await sql.query("INSERT INTO v2.sources VALUES ($1,$2,'repo-readme',$3,1,$4)", [...keys, commit, source]);
    await sql.query(`INSERT INTO v2.documents
      (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
      VALUES ($1,$2,'readme','repo-readme',$3,1,1,$4,$5,1)`, [...keys, commit, future, doc]);
    await sql.query("INSERT INTO v2.source_acl VALUES ($1,$2,'repo-readme',$1,$3,$4,1,true)", [...keys, worker.principalId, worker.actorId]);
    await sql.query("INSERT INTO v2.document_acl VALUES ($1,$2,'readme',$1,$3,$4,1,true)", [...keys, worker.principalId, worker.actorId]);
    const ciphertext = await encryption.seal(brain.keyId, content, { scope: gogo, brainId: brain.brainId, reference: ref });
    await sql.query("INSERT INTO v2.artifacts VALUES ($1,$2,'sample-readme',1,$3,$4,$5)", [...keys, ref.digest, ciphertext, brain.keyId]);
    await sql.query("INSERT INTO v2.artifact_documents VALUES ($1,$2,'sample-readme',1,$1,$2,'readme',$3,$4,1)",
      [...keys, commit, ref.digest]);
    await storeGrant(sql, liveToolGrant, ownerContext);
  });
  return { scope: gogo, brain: brain.brainId, ref };
}

void test('one approved GoGo Codex turn through Temporal, Docker, PostgreSQL and the usage ledger', { timeout: 300_000 }, async t => {
  assert.equal(process.env.CI, undefined, 'the real-node test is reserved for DEV');
  const env = realConfig.parse(process.env);
  const before = await hostPermit(env.V2_REAL_V1_PERMIT);
  const stateDir = await realpath(env.V2_REAL_STATE);
  // Burn the receipt before any test activity. A fresh DB cannot repeat the same operator window.
  await writeFile(join(stateDir, `real-${before.window}.used`), before.v1Receipt + '\n', { flag: 'wx', mode: 0o600 });
  const root = join(stateDir, 'snapshots');
  await mkdir(root, { recursive: true, mode: 0o700 });
  const repo = await realpath(env.V2_REAL_REPO);
  const git = (args: string[]) => execFileSync('/usr/bin/git', ['--no-replace-objects', '-C', repo, ...args], {
    timeout: 5000, maxBuffer: 128 * 1024, env: { PATH: '/usr/bin:/bin', GIT_NO_LAZY_FETCH: '1' },
  });
  const commit = git(['rev-parse', 'HEAD^{commit}']).toString().trim();
  const readme = git(['show', `${commit}:README.md`]);
  const after = async () => {
    const report = await hostPermit(env.V2_REAL_V1_PERMIT);
    assert.equal(report.window, before.window);
    t.diagnostic(JSON.stringify({ window: report.window, v1Receipt: report.v1Receipt,
      baseline: before.baseline, before: before.measurement, after: report.measurement, openRouterUsd: 0 }));
  };
  t.after(after);

  const docker = dockerClient(env.V2_DOCKER, env.V2_DOCKER_HOST);
  const daemon = await docker(['info', '--format', '{{.ID}}']);
  assert.equal(daemon.code, 0);
  const launcher = new DockerLauncher(docker, { image: env.V2_REAL_AGENT_IMAGE, egressImage: env.V2_REAL_EGRESS_IMAGE,
    operatorHome: await realpath(homedir()), daemonId: daemon.output.trim(), egressPrefix: 'gogo-v2-egress' });
  const slots = new ProviderSlots(join(stateDir, 'slots.sqlite'));
  t.after(() => slots.close());
  // The supervised measurement process continually refreshes this file and
  // revokes the permit when V1 reaches a threshold. Cancellation kills Docker
  // attach and fences the slot while the operator verifies physical stop.
  const watchdog = new AbortController();
  let monitoring = false;
  const timer = setInterval(() => {
    if (monitoring || watchdog.signal.aborted) return;
    monitoring = true;
    void hostPermit(env.V2_REAL_V1_PERMIT).then(sample => {
      if (sample.window !== before.window) watchdog.abort();
    }, () => watchdog.abort()).finally(() => { monitoring = false; });
  }, 1000);
  t.after(() => clearInterval(timer));

  await withTopology(async topology => {
    const pool = postgresPool(topology.app, 4);
    try {
      await seedFixture(topology.admin);
      const encryptionKey = randomBytes(32);
      const encryption = new ArtifactEncryption(() => Promise.resolve(encryptionKey));
      const input = await seedEvidence(topology.admin, readme, commit, encryption);
      const { broker } = dependencies(pool);
      const collector = new ContextCollector(broker, { read: 'reason-read', export: 'reason-export' }, registeredEvidence([{
        binding: { path, evidence: input, origin: { kind: 'file', repositoryId: 'example-repo',
          installationId: 'dev-fixture', sourceRevision: commit, locator: 'README.md' }, adapterId: 'pg-artifact', read: null, export: null },
        reader: new ArtifactEvidenceReader(encryption.open.bind(encryption)),
      }]), receipt => t.diagnostic(JSON.stringify(receipt)));
      const store = new ReasoningStore(broker, workerContext, collector, encryption, 'sample-key');
      const commands = new Commands(broker, {
        resolveDecision: (_context, _id, live) => Promise.resolve({
          ...decisionAuthority(live, { ...callback(live), expiresAt: future }), grants,
        }),
        reviewExecution: async () => !watchdog.signal.aborted && (await hostPermit(env.V2_REAL_V1_PERMIT)).window === before.window ? 'eligible' : 'blocked',
        authorizeAdmission: () => Promise.resolve(liveOwnerGrant), resolvePlanDigests: (_context, planPath) => {
      const review = fixtureReview(planPath);
      return Promise.resolve({ ...digests, ...(review && { review }) });
    },
        resolveReplan: () => Promise.reject(new Error('single turn fixture')),
      });
      const args = LaunchArguments.parse({ role: 'investigator', snapshot: {
        repositoryId: 'example-repo', commit, files: [{ path: 'README.md', digest: input.ref.digest }],
      }, input, evidence: [], grantEpoch: epoch, previous: null });
      const base = planAuthority();
      const action = { ...base.plan.tasks[0]!.allowedActions[0]!, argumentsDigest: canonicalDigest(args), capability: manifest.capability,
        tool: { manifestId: manifest.manifestId, manifestVersion: manifest.manifestVersion, manifestHash: canonicalDigest(manifest),
          destination: manifest.destination, argumentSchemaVersion: manifest.argumentSchemaVersion } };
      const objective = 'According to README.md, which branch integrates group PRs, and what is the current production-readiness status?';
      const task = base.plan.tasks[0]!;
      const tasks = [{ ...task, title: 'Report the branch and readiness status documented in README.md',
        dod: [{ ...task.dod[0]!, assertion: 'Quote the README passages that establish both answers.' }],
        baseRevision: commit, allowedPaths: ['README.md'], allowedActions: [action], evidence: [input.ref] }];
      const plan: PlanVersion = { ...base.plan, revision: 2, pinnedModels: [identity, critic], evidence: [input.ref], tasks,
        planning: planningMetadata({ requestedBy: base.plan.requestedBy, tasks, evidence: [input.ref] }, environmentId, identity) };
      const sequence = 5; // create, publish, approve, admit, start approved turn
      const fixture = effectAuthority({ ...base, plan, revision: sequence }, null);
      const attempt = { version: 1, path: fixture.recordedIntent.path, logicalActionId: fixture.recordedIntent.logicalActionId,
        sequence: 1, deliveryAttemptId: 'sample-attempt', recordedAt: early };
      const turn = parseTurn({ args, attempt, intent: { ...fixture.recordedIntent, approvedAction: action }, invocation: {
        version: 1, invocationId: fixture.execution.invocationId, scope: gogo, costCenterId: 'gogo', brainId: input.brain,
        issueId: '7', agentRole: 'investigator', phase: 'plan', traceId: 'real-node', correlationId: 'real-node',
        requested: identity, route: route.ledger, billingAccountId: 'shared-codex', reservedAt: early,
        work: { kind: 'execution', run: attempt.path, deliveryAttemptId: attempt.deliveryAttemptId,
          fixRoundId: fixture.recordedIntent.fixRoundId },
      } });
      const reason = await createReasoningActivity({
        store, broker, slots, launcher, root, window: before.window, requirements: () => Promise.resolve({ acceptance: [], contracts: [] }),
        resolveEffect: () => Promise.resolve({ currentRepositoryRevision: git(['rev-parse', 'HEAD^{commit}']).toString().trim(), currentRisk: 'low',
          grants, budgetAuthorized: !watchdog.signal.aborted }),
        resolvePlanDigests: (_context, planPath) => {
      const review = fixtureReview(planPath);
      return Promise.resolve({ ...digests, ...(review && { review }) });
    },
        recipient: () => worker, notify: event => { t.diagnostic(JSON.stringify({ notice: event.code, attempt: event.attempt, failure: event.failure })); return Promise.resolve(); },
        v1Permit: async provider => provider === 'codex' && !watchdog.signal.aborted
          && (await hostPermit(env.V2_REAL_V1_PERMIT)).window === before.window ? () => {} : null,
      });
      const connection = await NativeConnection.connect({ address: topology.first.address });
      try {
        const order = new GoalOrder(broker, workerContext, gogo, commands);
        const config = { connection, namespace, environmentId, buildId: 'v2-real-node', order, scope: gogo };
        const control = await createGoalWorker({ ...config, notifyWorkflow: event => {
          t.diagnostic(JSON.stringify({ workflowNotice: event.code, eventId: event.eventId }));
          return Promise.resolve();
        } });
        const guarded: typeof reason = input => reason({ ...input, signal: AbortSignal.any([input.signal, watchdog.signal]) });
        if (reason.cancelWaiter) guarded.cancelWaiter = reason.cancelWaiter;
        if (reason.relayNotices) guarded.relayNotices = reason.relayNotices;
        if (reason.prepare) guarded.prepare = reason.prepare;
        const workerPool = await createGoalWorker(config, guarded);
        const client = new Client({ namespace, connection: topology.first.connection });
        const ingress = new GoalIngress(broker, commands, client, environmentId);
        await control.runUntil(() => workerPool.runUntil(async () => {
          const handle = client.workflow.getHandle(opaqueWorkflowId(workflowKey(environmentId, path)));
          const status = async (wanted: (snapshot: Snapshot) => boolean) => {
            const signal = AbortSignal.any([t.signal, watchdog.signal, AbortSignal.timeout(100_000)]);
            for (;;) {
              signal.throwIfAborted();
              const state = await client.connection.withAbortSignal(signal, () =>
                client.connection.withDeadline(Date.now() + 3000, () => handle.query<Snapshot>(STATE_QUERY))).catch(() => null);
              if (state && wanted(state)) return state;
              await setTimeout(250, undefined, { signal });
            }
          };
          await ingress.submit(ownerContext, { ...fields(path, 'create', 0), kind: 'create_goal', goal: { ...goalFor(path), objective } });
          await seedPlanCritique(topology.admin, ownerContext, plan);
          await ingress.submit(ownerContext, { ...fields(path, 'plan', 1), kind: 'publish_plan', plan });
          await status(state => state.phase === 'awaiting_approval');
          await ingress.submit(ownerContext, { ...fields(path, 'approve', 2), kind: 'record_decision',
            callback: { ...callback({ ...base, plan, revision: 2 }), expiresAt: future } });
          await status(state => state.phase === 'executing');
          await provision(topology.admin, async sql => {
            const k = [scopeKey(gogo), manifest.manifestId, manifest.manifestVersion];
            await sql.query('INSERT INTO v2.tool_manifests VALUES ($1,$2,$3,$4,$5)', [...k, canonicalDigest(manifest), manifest]);
            await sql.query('INSERT INTO v2.tool_enablement VALUES ($1,$2,$3,true)', k);
            const b = fixture.isolation;
            await sql.query('INSERT INTO v2.execution_bindings VALUES ($1,$2,$3,$4,$5,$6,$7)',
              [k[0], b.queueId, b.credentialId, b.repositoryId, b.worktreeId, b.leaseId, b]);
            await sql.query('INSERT INTO v2.reasoning_requests VALUES ($1,$2,$3,$4)', [...goalKey(path), sequence, turn]);
            await sql.query(`INSERT INTO v2.reasoning_windows
              (scope_id,window_id,starts_at,ends_at,max_calls,openrouter_cap_micros) VALUES
              ($1,$2,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '10 minutes',1,0)`, [k[0], before.window]);
          });
          await broker.run(workerContext, { purpose: 'command', action: 'read' }, async sql => {
            const run = attempt.path;
            const k = [...goalKey(path), run.planId, run.taskId, run.executionRunId];
            const lease = { ...fixture.lease, acquiredAt: early, expiresAt: new Date(Date.now() + 180_000).toISOString() };
            // The Activity inserts the intent after reserving its invocation.
            await sql.query('INSERT INTO v2.executions VALUES ($1,$2,$3,$4,$5,$6)',
              [...k, { ...fixture.execution, requestedModel: identity, servedModel: null }]);
            await sql.query('INSERT INTO v2.leases VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)',
              [...k, lease.worktreeId, lease.leaseId, lease.epoch, lease.scopeEpoch, lease.state, lease.expiresAt, lease]);
          });
          await ingress.submit(ownerContext, { ...fields(path, 'start', 4), kind: 'goal_control',
            control: { kind: 'start_approved_reasoning' } });
          await status(state => state.phase === 'waiting_input' || state.phase === 'paused');
          const selected = plan.tasks[0]!;
          scanHistory(await handle.fetchHistory(), [objective, selected.title, selected.dod[0]!.assertion]);
          const result = await withConnection(topology.admin, async sql => {
            const reference = (await sql.query(`SELECT workflow_control->'checkpoint' AS ref FROM v2.outbox
              WHERE scope_id=$1 AND goal_id=$2 AND workflow_control->>'kind'='reasoned'`, [...goalKey(path)])).rows[0]?.ref;
            const usage = (await sql.query(`SELECT body FROM v2.usage_ledger WHERE scope_id=$1 AND invocation_id=$2
              AND kind='settlement'`, [scopeKey(gogo), turn.invocation.invocationId])).rows[0]?.body;
            const physical = (await sql.query('SELECT started_at FROM v2.delivery_attempts')).rows;
            const receipts = (await sql.query('SELECT status,evidence_digest FROM v2.effect_receipts')).rows;
            return { reference, usage, physical, receipts };
          });
          assert.equal(result.physical.length, 1);
          assert.ok(result.physical[0]?.started_at);
          assert.equal(result.receipts.length, 1);
          assert.equal(result.receipts[0]?.status, 'confirmed');
          const checkpoint = await store.readCheckpoint(path, EvidenceRefSchema.parse(result.reference), t.signal);
          const ledger = UsageLedgerRecordSchema.parse(result.usage);
          assert.equal(ledger.kind, 'settlement');
          assert.deepEqual(ledger.served, identity);
          assert.equal(ledger.servedSource, 'attested_requested');
          assert.equal(providerVerifiedModel(ledger), null);
          assert.equal(checkpoint.outcome.kind, 'handoff');
          assert.equal(checkpoint.outcome.next, 'challenger');
          const { reply } = checkpoint.outcome;
          assert.equal(reply.kind, 'proposal');
          const passages = (reply.claims ?? []).flatMap(claim => {
            if (claim.kind !== 'verified_fact') return [];
            assert.deepEqual(claim.citation, input.ref);
            const passage = readme.subarray(claim.start, claim.end).toString('utf8');
            assert.equal(claim.statement, passage);
            return [passage];
          });
          assert.ok(passages.some(passage => /\bdevelop\b/.test(passage)), 'missing branch fact');
          assert.ok(passages.some(passage => /not production ready/i.test(passage)), 'missing readiness fact');
          t.diagnostic(JSON.stringify({ invocation: ledger.invocation.invocationId, citation: input.ref,
            requested: ledger.invocation.requested, providerVerifiedModel: providerVerifiedModel(ledger), servedSource: ledger.servedSource, receipt: result.receipts[0]?.evidence_digest, units: ledger.units, cost: ledger.cost }));
        }));
      } finally { await connection.close(); }
    } finally { await pool.end(); }
  });
});
