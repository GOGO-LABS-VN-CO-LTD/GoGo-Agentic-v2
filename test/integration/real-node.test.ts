import { LegacyContextCollectorFixture as ContextCollector, LegacyReasoningStoreFixture as ReasoningStore, LegacyCommandsFixture as Commands, LegacyGoalIngressFixture as GoalIngress } from '../fixtures/legacy-ingress.ts';
import { EvidenceRefSchema } from '../../src/contracts/scope.ts';
import { providerVerifiedModel } from '../../src/contracts/cli.ts';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdir, readFile, realpath, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createInterface } from 'node:readline/promises';
import { setTimeout } from 'node:timers/promises';
import { Client } from '@temporalio/client';
import { NativeConnection } from '@temporalio/worker';
import { z } from 'zod';
import { canonicalDigest, planBytes, planDigest, sha256 } from '../../src/contracts/digests.ts';
import type { PlanVersion } from '../../src/contracts/domain.ts';
import type { Brain, Document, Source } from '../../src/contracts/expansion.ts';
import { UsageLedgerRecordSchema } from '../../src/contracts/usage.ts';
import { dockerClient, DockerLauncher } from '../../src/launcher/docker.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { ArtifactEvidenceReader } from '../../src/context/artifacts.ts';
import { provenanceManifest, registeredEvidence } from '../../src/context/collection.ts';
import { NO_BRAIN } from '../../src/brain/activity.ts';
import { createReasoningActivity } from '../../src/reasoning/activity.ts';
import { openRouterTurn } from '../../src/reasoning/api-turn.ts';
import { MAX_CORRECTIONS } from '../../src/reasoning/graph.ts';
import { launcherTool, reasoningApiReserveMicros, ROUTES } from '../../src/reasoning/routes.ts';
import { LaunchArguments, parseTurn } from '../../src/reasoning/store.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { goalKey, workflowKey } from '../../src/persistence/commands.ts';
import { postgresPool, scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { createGoalWorker } from '../../src/temporal/worker.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { STATE_QUERY } from '../../src/temporal/workflows/protocol.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { callback, decisionAuthority, effectAuthority, epoch, gogo, grantAuthority, hash, owner,
  ownerGrant, planAuthority, planningMetadata, tool, worker, workerGrant } from '../contracts/fixtures.ts';
import { assembleCandidates, isPlanCopy, planCopyFailures } from '../../src/planning/candidates.ts';
import { critiqueRequests, PlanCritic } from '../../src/planning/critique.ts';
import type { CritiqueAuthority } from '../../src/planning/critique.ts';
import { attestCritique } from '../../src/planning/critique-attestation.ts';
import { critiqueEvidenceReader, critiqueState, PostgresCritiqueLedger } from '../../src/planning/critique-ledger.ts';
import type { EvidenceRef } from '../../src/contracts/scope.ts';
import type { Role } from '../../src/reasoning/routes.ts';
import { fixtureBroker, fixtureEffectsPolicy, provision, storeEffectGrant, storeGrant } from './pg-fixture.ts';
import { reconcileTaskResource } from '../../src/persistence/effects.ts';
import { assertReadmePreflight, branchFact, readinessFact } from './real-node-readme.ts';
import { approvalPath as path, dependencies, environmentId, fields, goalFor, namespace,
  ownerContext, scanHistory, seedFixture } from './temporal-fixture.ts';
import { withTopology } from './temporal-topology.ts';

const realConfig = z.object({
  V2_REAL_NODE_ENTRY: z.literal('npm'),
  V2_REAL_NODE: z.literal('g3-verified-author'),
  V2_REAL_OPENROUTER_KEY: z.string().trim().min(1),
  V2_REAL_REPO: z.string().min(1),
  V2_REAL_AGENT_IMAGE: z.string().min(1),
  V2_REAL_EGRESS_IMAGE: z.string().min(1),
  V2_REAL_STATE: z.string().min(1),
  V2_REAL_CLAUDE_TOKEN_FILE: z.string().min(1).optional(),
  V2_REAL_V1_PERMIT: z.string().min(1),
  V2_DOCKER: z.string().min(1),
  V2_DOCKER_HOST: z.string().startsWith('unix:///'),
});
const permitSchema = z.strictObject({
  window: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,49}$/),
  expiresAt: z.iso.datetime(), sampleAt: z.iso.datetime(), exclusiveCodexWindow: z.literal(true),
  exclusiveClaudeWindow: z.literal(true), g3VerifiedAuthor: z.literal(true),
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
const modelFor = (role: Role) => {
  const { provider, model, family } = ROUTES[role];
  return { provider, model, family };
};
const liveOwnerGrant = { ...ownerGrant, kind: 'direct', expiresAt: future } as const;
const tools = Object.fromEntries(Object.values(ROUTES).map(({ provider }) => {
  const pin = launcherTool(provider);
  const manifest = { ...tool, manifestId: pin.manifestId, manifestVersion: pin.manifestVersion,
    capability: { ...tool.capability, capabilityId: pin.capabilityId, purpose: pin.purpose, exportAllowed: provider === 'openrouter',
      resource: { scope: gogo, kind: 'tool' as const, resourceId: pin.manifestId } },
    destination: pin.destination, argumentSchemaVersion: pin.argumentSchemaVersion, approvalClass: 'read_only' as const };
  const grant = { ...workerGrant, grantId: pin.capabilityId, capability: manifest.capability,
    kind: 'direct' as const, expiresAt: future };
  return [provider, { manifest, grant }];
}));
const grants = { ...grantAuthority([liveOwnerGrant, ...Object.values(tools).map(item => item.grant)]), denyWatermark: 0, replayedDenyWatermark: 0 };
const digests = { effectiveConfigDigest: hash, grantSnapshotDigest: hash, budgetPolicyDigest: hash };

async function seedEvidence(admin: ConnectionPool, content: Buffer, commit: string, encryption: ArtifactEncryption,
  caller: Parameters<typeof storeEffectGrant>[2]) {
  const brain: Brain = { version: 1, kind: 'product', scope: gogo, brainId: 'gogo-sample',
    ownerPrincipalId: worker.principalId, keyId: 'sample-key' };
  const ref = { evidenceId: 'sample-readme', revision: 1, digest: sha256(content) };
  const source: Source = { version: 1, scope: gogo, brainId: brain.brainId, sourceId: 'repo-readme', sourceRevision: commit,
    aclRevision: 1, collectorPrincipalId: worker.principalId, observedAt: early, digest: ref.digest };
  const doc: Document = { version: 1, scope: gogo, brainId: brain.brainId, documentId: 'readme', classification: 'private',
    digest: ref.digest, source, freshUntil: future };
  await provision(admin, async sql => {
    const keys = [scopeKey(gogo), brain.brainId];
    await sql.query(`UPDATE v2.memberships SET purposes=ARRAY['command','jobs','dispatch','reason-export','reason-read','reason','execution'],
      privileges=ARRAY['read','export','goal_read','command','jobs','dispatch','finance']
      WHERE scope_id=$1`, [keys[0]]);
    await sql.query('INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)',
      [...keys, brain.ownerPrincipalId, brain.keyId, brain]);
    await sql.query("INSERT INTO v2.sources VALUES ($1,$2,'repo-readme',$3,1,$4)", [...keys, commit, source]);
    await sql.query(`INSERT INTO v2.documents
      (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
      VALUES ($1,$2,'readme','repo-readme',$3,1,1,$4,$5,1)`, [...keys, commit, future, doc]);
    for (const actor of [owner, worker]) {
      await sql.query("INSERT INTO v2.source_acl VALUES ($1,$2,'repo-readme',$1,$3,$4,1,true)", [...keys, actor.principalId, actor.actorId]);
      await sql.query("INSERT INTO v2.document_acl VALUES ($1,$2,'readme',$1,$3,$4,1,true)", [...keys, actor.principalId, actor.actorId]);
    }
    const ciphertext = await encryption.seal(brain.keyId, content, { scope: gogo, brainId: brain.brainId, reference: ref });
    await sql.query("INSERT INTO v2.artifacts VALUES ($1,$2,'sample-readme',1,$3,$4,$5)", [...keys, ref.digest, ciphertext, brain.keyId]);
    await sql.query("INSERT INTO v2.artifact_documents VALUES ($1,$2,'sample-readme',1,$1,$2,'readme',$3,$4,1)",
      [...keys, commit, ref.digest]);
    for (const { manifest, grant } of Object.values(tools)) {
      await storeGrant(sql, grant, ownerContext);
      await storeEffectGrant(sql, ownerContext, caller, 'effect.preplan_read', manifest.capability.resource, 'reason');
      await storeEffectGrant(sql, ownerContext, caller, 'effect.dispatch', manifest.capability.resource, 'execution');
      const key = [keys[0], manifest.manifestId, manifest.manifestVersion];
      await sql.query('INSERT INTO v2.tool_manifests VALUES ($1,$2,$3,$4,$5)', [...key, canonicalDigest(manifest), manifest]);
      await sql.query('INSERT INTO v2.tool_enablement VALUES ($1,$2,$3,true)', key);
    }
  });
  return { scope: gogo, brain: brain.brainId, ref };
}

void test('G3 verified author through real providers, critique, Owner approval and admission', { timeout: 600_000 }, async t => {
  assert.equal(process.env.CI, undefined, 'the real-node test is reserved for DEV');
  const env = realConfig.parse(process.env);
  delete process.env.V2_REAL_OPENROUTER_KEY;
  assert.ok(process.stdin.isTTY, 'the Owner must be present at the CLI');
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
  assertReadmePreflight(readme.toString('utf8'));
  let knownOpenRouterUsd = 0;
  let unknownOpenRouterCharges = 0;
  let openRouterCalls = 0;
  let openRouterReservedMicros: number | 'unavailable' = 'unavailable';
  const after = async () => {
    t.diagnostic(JSON.stringify({ window: before.window, knownOpenRouterUsd, unknownOpenRouterCharges, openRouterReservedMicros }));
    const report = await hostPermit(env.V2_REAL_V1_PERMIT);
    assert.equal(report.window, before.window);
    t.diagnostic(JSON.stringify({ window: report.window, v1Receipt: report.v1Receipt,
      baseline: before.baseline, before: before.measurement, after: report.measurement }));
  };
  t.after(after);

  const docker = dockerClient(env.V2_DOCKER, env.V2_DOCKER_HOST);
  const daemon = await docker(['info', '--format', '{{.ID}}']);
  assert.equal(daemon.code, 0);
  const operatorHome = await realpath(homedir());
  const launcher = new DockerLauncher(docker, { image: env.V2_REAL_AGENT_IMAGE, egressImage: env.V2_REAL_EGRESS_IMAGE,
    operatorHome, daemonId: daemon.output.trim(), egressPrefix: 'gogo-v2-egress',
    credentialState: join(stateDir, 'launcher-credentials'),
    credentialBindings: { [canonicalDigest(gogo)]: { codex: { operatorHome }, claude: { operatorHome,
      ...(env.V2_REAL_CLAUDE_TOKEN_FILE !== undefined && { claudeTokenFile: env.V2_REAL_CLAUDE_TOKEN_FILE }) } } } });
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
      if (sample.window !== before.window || sample.v1Receipt !== before.v1Receipt) watchdog.abort();
    }, () => watchdog.abort()).finally(() => { monitoring = false; });
  }, 1000);
  t.after(() => clearInterval(timer));

  await withTopology(async topology => {
    const pool = postgresPool(topology.app, 4);
    try {
      const { ownerContext, workerContext } = await seedFixture(topology.admin);
      const encryptionKey = randomBytes(32);
      const encryption = new ArtifactEncryption(() => Promise.resolve(encryptionKey));
      const input = await seedEvidence(topology.admin, readme, commit, encryption, workerContext);
      const { broker } = dependencies(pool);
      const collector = new ContextCollector(broker, { read: 'reason-read', export: 'reason-export' }, registeredEvidence([{
        binding: { path, evidence: input, origin: { kind: 'file', repositoryId: 'example-repo',
          installationId: 'dev-fixture', sourceRevision: commit, locator: 'README.md' }, adapterId: 'pg-artifact', read: null, export: null },
        reader: new ArtifactEvidenceReader(encryption.open.bind(encryption)),
      }]), receipt => t.diagnostic(JSON.stringify(receipt)));
      const store = new ReasoningStore(broker, workerContext, collector, encryption, 'sample-key');
      const base = planAuthority();
      const objective = 'Report the integration branch and production-readiness status as stated in the pinned README. '
        + 'Provide exact supporting quotes and describe a repeatable verification using git show. Use a plain-text summary with paraphrased findings '
        + 'and put exact quotes only in the claims. Do not propose any changes.';
      const requirements = { acceptance: [], contracts: [] };
      const policy = { effectiveConfigDigest: hash, ownerEnabledCompact: false,
        infrastructure: false, securitySensitive: false, skillDigest: hash };
      const review = { requirements, ownerQuestions: [], readEvidence: critiqueEvidenceReader(collector) };
      const resolvePlanDigests = () => Promise.resolve({ ...digests, review });
      const permitCurrent = async () => {
        if (watchdog.signal.aborted) return false;
        const permit = await hostPermit(env.V2_REAL_V1_PERMIT);
        return permit.window === before.window && permit.v1Receipt === before.v1Receipt;
      };
      const commands = new Commands(broker, {
        resolveDecision: (_context, _id, live) => Promise.resolve({
          ...decisionAuthority(live, { ...callback(live), expiresAt: before.expiresAt }), grants,
        }),
        reviewExecution: async () => await permitCurrent() ? 'eligible' : 'blocked',
        authorizeAdmission: () => Promise.resolve(liveOwnerGrant), resolvePlanDigests,
        bindAnswer: (_context, _path, answer) => Promise.resolve(canonicalDigest(answer.answer) === canonicalDigest(input.ref)),
        resolveReplan: () => Promise.reject(new Error('real-node requires the original candidate')),
      });
      const attest = fixtureBroker(topology.admin, { head: () => Promise.resolve({ sequence: 0, hash: '0'.repeat(64) }) }, true);
      const critiqueLedger = new PostgresCritiqueLedger(broker, attest);
      const critic = new PlanCritic(critiqueLedger, collector, {
        run: () => assert.fail('expected fenced Temporal critique dispatch'),
        queueAndNotify: () => assert.fail('expected durable Activity notice'),
      }, () => assert.fail('a clean candidate needs no dispositions'));
      let critique: { candidate: Awaited<ReturnType<typeof assembleCandidates>>['candidate']; authority: CritiqueAuthority } | null = null;
      let providerStopped = false;
      let stopReason: string | undefined;
      const callOpenRouter = openRouterTurn(env.V2_REAL_OPENROUTER_KEY);
      const reason = await createReasoningActivity({
        brain: NO_BRAIN, effectPolicy: fixtureEffectsPolicy(pool),
        store, broker, slots, launcher, root, window: before.window, requirements: () => Promise.resolve(requirements),
        resolveEffect: () => Promise.resolve({ currentRepositoryRevision: git(['rev-parse', 'HEAD^{commit}']).toString().trim(), currentRisk: 'low',
          grants, budgetAuthorized: !watchdog.signal.aborted && !providerStopped }),
        resolvePlanDigests,
        recipient: () => owner,
        notify: event => {
          t.diagnostic(JSON.stringify({ notice: event.code, attempt: event.attempt, failure: event.failure }));
          if (providerStopped) stopReason = event.code;
          return Promise.resolve();
        },
        v1Permit: async () => await permitCurrent() ? () => {} : null,
        apiTurn: async (role, prompt, signal) => {
          assert.ok(!providerStopped && await permitCurrent(), 'OpenRouter permit unavailable');
          openRouterCalls++;
          unknownOpenRouterCharges++;
          const result = await callOpenRouter(role, prompt, signal);
          if (result.billedUsd !== undefined) {
            knownOpenRouterUsd += result.billedUsd;
            unknownOpenRouterCharges--;
          }
          const diagnostic = result.receipt.failure?.openRouter;
          if (diagnostic) t.diagnostic(JSON.stringify({ openRouter: diagnostic }));
          providerStopped = !providerVerifiedModel(result.receipt) || result.overReserve === true;
          return result;
        },
        critique: { critic, resolve: () => Promise.resolve(critique) },
      });
      // Reserve revisions for both turn envelopes and the candidate before it is published.
      let planRevision = 0;
      const provisionTurn = async (role: Role, sequence: number, previous: EvidenceRef | null, critiqueRequestDigest?: string) => {
        const revision = ++planRevision;
        const name = 'real-' + sequence;
        const identity = modelFor(role);
        const route = ROUTES[role];
        const { manifest, grant } = tools[route.provider]!;
        const args = LaunchArguments.parse({ role, snapshot: {
          repositoryId: 'example-repo', commit, files: [{ path: 'README.md', digest: input.ref.digest }],
        }, input, evidence: [], grantEpoch: epoch, previous, ...(critiqueRequestDigest && { critiqueRequestDigest }) });
        const action = { capability: manifest.capability, argumentsDigest: canonicalDigest(args),
          grant: { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch },
          tool: { manifestId: manifest.manifestId, manifestVersion: manifest.manifestVersion, manifestHash: canonicalDigest(manifest),
            destination: manifest.destination, argumentSchemaVersion: manifest.argumentSchemaVersion } };
        const planPath = { ...path, planId: `real-${revision}-envelope` };
        const tasks = base.plan.tasks.map(item => ({ ...item, path: { ...planPath, taskId: item.path.taskId },
          repositoryId: args.snapshot.repositoryId, baseRevision: commit, allowedPaths: ['README.md'],
          allowedActions: [action], evidence: [input.ref] }));
        const plan: PlanVersion = { ...base.plan, path: planPath, revision, pinnedModels: [identity], tasks, evidence: [input.ref],
          planning: planningMetadata({ requestedBy: owner, tasks, evidence: [input.ref] }, environmentId, identity) };
        const sample = effectAuthority({ ...base, plan, revision: sequence }, null);
        const run = { ...tasks[0]!.path, executionRunId: name + '-run' };
        const isolation = { ...sample.isolation, worktreeId: name + '-tree', leaseId: name + '-lease' };
        const intent = { ...sample.recordedIntent, path: run, expectedRevision: sequence, approvedAction: action,
          logicalActionId: name + '-action' };
        const attempt = { version: 1, path: run, logicalActionId: intent.logicalActionId,
          sequence: 1, deliveryAttemptId: name + '-attempt', recordedAt: early };
        const turn = parseTurn({ args, attempt, intent, invocation: {
          version: 1, invocationId: name + '-invocation', scope: gogo, costCenterId: 'gogo', brainId: input.brain,
          issueId: '10', agentRole: role, phase: critiqueRequestDigest ? 'critique' : 'plan', traceId: 'real-node', correlationId: 'real-node',
          requested: identity, route: route.ledger, billingAccountId: 'real-' + route.provider, reservedAt: new Date().toISOString(),
          work: { kind: 'execution', run, deliveryAttemptId: attempt.deliveryAttemptId, fixRoundId: intent.fixRoundId },
        } });
        const keys = [...goalKey(path), run.planId, run.taskId, run.executionRunId];
        await withConnection(topology.admin, async sql => {
          await sql.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
            VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...goalKey(path), run.planId, plan.revision, planDigest(plan), plan, planBytes(plan)]);
          await sql.query('INSERT INTO v2.plan_tasks VALUES ($1,$2,$3,$4)', keys.slice(0, 4));
        });
        await provision(topology.admin, async sql => {
          await storeEffectGrant(sql, ownerContext, workerContext, 'effect.reconcile', reconcileTaskResource(run), 'execution');
          await sql.query('INSERT INTO v2.execution_bindings VALUES ($1,$2,$3,$4,$5,$6,$7)',
            [keys[0], isolation.queueId, isolation.credentialId, isolation.repositoryId, isolation.worktreeId, isolation.leaseId, isolation]);
          await sql.query('INSERT INTO v2.reasoning_requests VALUES ($1,$2,$3,$4)', [...goalKey(path), sequence, turn]);
        });
        await broker.run(workerContext, { purpose: 'command', action: 'read' }, async sql => {
          const lease = { ...sample.lease, path: run, leaseId: isolation.leaseId, worktreeId: isolation.worktreeId,
            acquiredAt: early, expiresAt: before.expiresAt };
          await sql.query('INSERT INTO v2.executions VALUES ($1,$2,$3,$4,$5,$6)', [...keys, {
            ...sample.execution, path: run, invocationId: turn.invocation.invocationId,
            isolation, requestedModel: identity, servedModel: null,
          }]);
          await sql.query('INSERT INTO v2.leases VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)',
            [...keys, lease.worktreeId, lease.leaseId, lease.epoch, lease.scopeEpoch, lease.state, lease.expiresAt, lease]);
        });
        return turn;
      };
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
              assert.equal(stopReason, undefined, 'OpenRouter window stopped after unavailable identity or exceeded reserve');
              const state = await client.connection.withAbortSignal(signal, () =>
                client.connection.withDeadline(Date.now() + 3000, () => handle.query<Snapshot>(STATE_QUERY))).catch(() => null);
              if (state && wanted(state)) return state;
              if (state?.blocked || state?.recovery?.incident || state?.phase === 'paused') {
                assert.fail('real-node workflow stopped before the expected checkpoint');
              }
              await setTimeout(250, undefined, { signal });
            }
          };
          await provision(topology.admin, async sql => {
            await sql.query(`INSERT INTO v2.reasoning_windows
              (scope_id,window_id,starts_at,ends_at,max_calls,openrouter_cap_micros,lane) VALUES
              ($1,$2,clock_timestamp(),$3,20,5000000,'g3')`, [scopeKey(gogo), before.window, before.expiresAt]);
          });
          await ingress.submit(ownerContext, { ...fields(path, 'create', 0), kind: 'create_goal', goal: { ...goalFor(path), objective } });
          let state = await status(item => item.cursor.sequence === 1);
          let previous: EvidenceRef | null = null;
          const runTurn = async (role: Role, requestDigest?: string) => {
            const cursorSequence = state.cursor.sequence;
            const turn = await provisionTurn(role, cursorSequence + 1, previous, requestDigest);
            const control = previous
              ? { kind: 'answer' as const, wait: previous, epoch: state.wait!.epoch, answer: input.ref }
              : { kind: 'start_reasoning' as const };
            await ingress.submit(ownerContext, { ...fields(path, 'turn-' + cursorSequence, cursorSequence), kind: 'goal_control', control });
            state = await status(item => item.cursor.sequence >= cursorSequence + 2 && !item.reasoning
              && (item.phase === 'planning' || item.phase === 'waiting_input'));
            const result = await withConnection(topology.admin, async sql => {
              const reference = (await sql.query(`SELECT workflow_control->'checkpoint' AS ref FROM v2.outbox
                WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3 AND workflow_control->>'kind'='reasoned'`,
              [...goalKey(path), state.cursor.sequence])).rows[0]?.ref;
              const usage = (await sql.query(`SELECT body FROM v2.usage_ledger WHERE scope_id=$1 AND invocation_id=$2
                AND kind='settlement'`, [scopeKey(gogo), turn.invocation.invocationId])).rows[0]?.body;
              const physical = (await sql.query('SELECT started_at FROM v2.delivery_attempts WHERE attempt_id=$1', [turn.attempt.deliveryAttemptId])).rows;
              const receipts = (await sql.query('SELECT status,evidence_digest FROM v2.effect_receipts WHERE attempt_id=$1',
                [turn.attempt.deliveryAttemptId])).rows;
              return { reference, usage, physical, receipts };
            });
            assert.equal(result.physical.length, 1);
            assert.ok(result.physical[0]?.started_at);
            assert.equal(result.receipts.length, 1);
            assert.equal(result.receipts[0]?.status, 'confirmed');
            const reference = EvidenceRefSchema.parse(result.reference);
            const usage = UsageLedgerRecordSchema.parse(result.usage);
            assert.equal(usage.kind, 'settlement');
            if (usage.outcome !== 'succeeded') {
              const waited = await store.readCheckpoint(path, reference, t.signal).catch(() => null);
              const outcome = waited?.outcome as { kind?: string; code?: string; unknowns?: { statement?: string }[] } | undefined;
              t.diagnostic(JSON.stringify({ role, outcome: usage.outcome, failure: usage.failure ?? null,
                checkpoint: outcome ? { kind: outcome.kind, code: outcome.code ?? null,
                  unknowns: (outcome.unknowns ?? []).map(item => String(item.statement ?? '').slice(0, 240)) } : null }));
            }
            assert.equal(usage.outcome, 'succeeded');
            assert.deepEqual(usage.served, modelFor(role));
            assert.deepEqual(providerVerifiedModel(usage), role === 'supervisor' ? null : modelFor(role));
            t.diagnostic(JSON.stringify({ role, invocation: usage.invocation.invocationId, served: usage.served,
              servedSource: usage.servedSource, receipt: result.receipts[0]?.evidence_digest, units: usage.units, cost: usage.cost }));
            previous = state.wait ? reference : null;
            return { usage, checkpoint: requestDigest ? null : await store.readCheckpoint(path, reference, t.signal) };
          };

          const supervisor = await runTurn('supervisor');
          assert.equal(supervisor.checkpoint?.outcome.kind, 'handoff');
          assert.equal(supervisor.usage.servedSource, 'attested_requested');
          let corrections = 0;
          for (;;) {
            const author = await runTurn('investigator');
            assert.equal(author.checkpoint?.outcome.kind, 'handoff');
            assert.equal(author.checkpoint.outcome.next, 'challenger');
            assert.deepEqual(providerVerifiedModel(author.checkpoint.receipt), modelFor('investigator'));
            const challenge = await runTurn('challenger');
            assert.equal(challenge.checkpoint?.outcome.kind, 'handoff');
            assert.notEqual(challenge.usage.served?.family, author.usage.served?.family);
            if (challenge.checkpoint.outcome.next === 'synthesis') break;
            assert.equal(challenge.checkpoint.outcome.next, 'investigator');
            assert.ok(++corrections <= MAX_CORRECTIONS, 'challenger correction limit exceeded');
          }
          const synthesis = await runTurn('synthesis');
          assert.equal(synthesis.checkpoint?.outcome.kind, 'complete');
          const { reply } = synthesis.checkpoint.outcome;
          assert.equal(reply.kind, 'proposal');
          const facts = (reply.claims ?? []).flatMap(claim => {
            if (claim.kind !== 'verified_fact') return [];
            assert.deepEqual(claim.citation, input.ref);
            const quote = readme.subarray(claim.start, claim.end).toString('utf8');
            assert.equal(quote, claim.statement);
            return [{ kind: 'verified_fact' as const, quote, statement: quote, citation: input.ref }];
          });
          assert.ok(facts.some(({ quote }) => branchFact.test(quote)), 'missing branch fact');
          assert.ok(facts.some(({ quote }) => readinessFact.test(quote)), 'missing readiness fact');
          const exported = await collector.use(ownerContext, path, [input], 'export', t.signal, provenanceManifest);
          const task = base.plan.tasks[0]!;
          const title = 'Verify the integration branch and readiness in the pinned README';
          const dod = { ...task.dod[0]!, assertion: 'Record both verified README passages and the Git commit used for the check' };
          if (!isPlanCopy(reply.summary)) {
            t.diagnostic(JSON.stringify({ failedRules: planCopyFailures(reply.summary), summaryLength: reply.summary.length }));
          }
          const { candidate } = await assembleCandidates(ownerContext, {
            ...digests, path, revision: ++planRevision, scopeEpoch: epoch, membershipEpoch: epoch, runtimeDigestVersion: 2,
            planIds: [base.plan.path.planId], parent: null, approvalCapabilityId: base.plan.approvalCapabilityId,
            author: { subject: owner, servedModel: modelFor('synthesis') }, pinnedModels: [modelFor('synthesis'), modelFor('challenger')],
            skillDigests: [hash], riskFloor: 'low', requirements, ownerQuestions: [], evidence: [input], exported,
            rollback: 'Discard the read-only verification result',
            repositories: [{ repositoryId: 'example-repo', installationId: 'dev-fixture', baseRevision: commit,
              allowedPaths: ['README.md'], riskFloor: 'low', actions: [], commands: [{ commandId: 'check', argv: ['git', 'show', commit + ':README.md'] }],
              checks: [{ dod, commandId: 'check', requiredCommands: [], owner, environmentId, acceptance: [] }] }],
          }, { candidate: { interpretation: reply.summary, risk: 'low', riskNotes: [], estimate: { minutes: 5, costMicrodollars: 0 },
            claims: facts, ownerQuestions: [], evidence: [input.ref], tasks: [{ taskId: task.path.taskId, title,
              repositoryId: 'example-repo', risk: 'low', dependencies: [], allowedPaths: ['README.md'], commands: [], checks: [dod.dodId],
              actions: [], evidence: [input.ref], produces: [], consumes: [] }] }, alternatives: [] }, collector, t.signal);
          const { plan } = candidate;
          const readAuthor = () => Promise.resolve({ planDigest: candidate.digest, usage: synthesis.usage });
          const authority: CritiqueAuthority = { live: { ...base, plan, revision: plan.revision }, policy, requirements, evidence: [input], readAuthor };
          critique = { candidate, authority };

          // Exercise the same real database's critique gate using the observed receipts.
          const requests = critiqueRequests(plan, policy, requirements, [input], canonicalDigest(exported));
          for (const [name, usage] of [
            ['alias', { ...synthesis.usage, served: { ...modelFor('synthesis'), model: 'openai/gpt-6.2-astra:alias' } }],
            ['null model', { ...synthesis.usage, served: null, servedSource: null }],
            ['missing provider request ID', { ...synthesis.usage, providerRequestId: null }],
            ['mismatched provider request ID', { ...synthesis.usage, providerRequestId: 'wrong-provider-event' }],
            ['forged Codex source', { ...supervisor.usage, servedSource: 'provider_reported' }],
          ] as const) {
            const rejected = await critic.review(workerContext, candidate, { ...authority,
              readAuthor: () => Promise.resolve({ planDigest: candidate.digest, usage }),
            }, t.signal, { requestDigest: canonicalDigest(requests[0]), dispatch: {
              run: () => assert.fail('invalid author reached dispatch'),
              queueAndNotify: () => Promise.resolve(),
            } });
            assert.equal(rejected.kind, 'queued', name);
            assert.equal(rejected.reason, 'independent_family_unverified');
            assert.deepEqual(await critiqueLedger.read(workerContext, plan), []);
          }
          for (const [index, request] of requests.entries()) {
            await runTurn('challenger', canonicalDigest(request));
            if (index === 0) {
              const first = critiqueState(plan, await critiqueLedger.read(workerContext, plan)).verdicts[0]!;
              const second = requests[1]!;
              // Retain the real session while rebinding the other slot's unique identifiers.
              const replay = { ...first, slot: second.slot, invocationId: first.invocationId + '-replay', requestDigest: canonicalDigest(second),
                critique: { ...first.critique, disciplines: second.review.map(item => item.discipline) } };
              await assert.rejects(() => critiqueLedger.append(workerContext, plan, replay, attestCritique(workerContext, plan, replay)),
                { code: '23505', constraint: 'plan_critique_fresh_session' });
            }
          }
          const checked = critiqueState(plan, await critiqueLedger.read(workerContext, plan));
          assert.equal(checked.ready, true);
          assert.equal(checked.verdicts.length, 4);

          await ingress.submit(ownerContext, { ...fields(path, 'publish', state.cursor.sequence), kind: 'publish_plan', plan });
          state = await status(item => item.phase === 'awaiting_approval');
          const terminal = createInterface({ input: process.stdin, output: process.stdout });
          try {
            const reply = await terminal.question(`Review the candidate below. To approve, enter its digest ${candidate.digest}\n${candidate.canonicalBytes}\n`,
              { signal: AbortSignal.any([t.signal, watchdog.signal]) });
            assert.equal(reply.trim(), candidate.digest, 'Owner approval missing or digest mismatch');
          } finally { terminal.close(); }
          assert.ok(await permitCurrent());
          await ingress.submit(ownerContext, { ...fields(path, 'approve', state.cursor.sequence), kind: 'record_decision',
            callback: { ...callback({ ...base, plan, revision: state.cursor.sequence }), expiresAt: before.expiresAt } });
          await status(item => item.phase === 'executing');
          const admitted = await withConnection(topology.admin, async sql => ({
            head: (await sql.query('SELECT admission_open FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2', [...goalKey(path)])).rows[0],
            budget: (await sql.query('SELECT calls,reserved_micros FROM v2.reasoning_windows WHERE scope_id=$1 AND window_id=$2',
              [scopeKey(gogo), before.window])).rows[0],
          }));
          assert.equal(admitted.head?.admission_open, true);
          assert.equal(openRouterCalls, 2 + corrections);
          assert.deepEqual(admitted.budget, { calls: 8 + 2 * corrections,
            reserved_micros: (1 + corrections) * reasoningApiReserveMicros(ROUTES.investigator)
              + reasoningApiReserveMicros(ROUTES.synthesis) });
          scanHistory(await handle.fetchHistory(), [objective, title, dod.assertion, reply.summary]);
          t.diagnostic(JSON.stringify({ planDigest: candidate.digest, critique: 'passed', admission: 'open', ...admitted.budget }));
        }));
      } finally { await connection.close(); }
    } finally {
      try {
        const { rows } = await withConnection(topology.admin, sql => sql.query(
          'SELECT reserved_micros FROM v2.reasoning_windows WHERE scope_id=$1 AND window_id=$2',
          [scopeKey(gogo), before.window]));
        const reserved = rows[0]?.reserved_micros;
        if (typeof reserved === 'number') openRouterReservedMicros = reserved;
      } catch {
        // Leave the diagnostic unavailable and preserve any original test failure.
      }
      await pool.end();
    }
  });
});
