import type { DenialAuthority } from '../../src/persistence/postgres.ts';
import { LegacyContextCollectorFixture as ContextCollector, LegacyCommandsFixture as Commands, LegacyReasoningStoreFixture as ReasoningStore } from '../fixtures/legacy-ingress.ts';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { MockActivityEnvironment } from '@temporalio/testing';
import { ArtifactEvidenceReader, goalArtifactCollector, provisionGoalArtifact, registerGoalArtifact } from '../../src/context/artifacts.ts';
import type { GoalArtifactAccess } from '../../src/context/artifacts.ts';
import { provenanceManifest, registeredEvidence } from '../../src/context/collection.ts';
import type { Origin, ScopedEvidence } from '../../src/context/collection.ts';
import { canonicalDigest, planBytes, planDigest, sha256 } from '../../src/contracts/digests.ts';
import type { PlanVersion } from '../../src/contracts/domain.ts';
import type { Brain, Document, Source, ToolManifest } from '../../src/contracts/expansion.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { GoalPath, Product } from '../../src/contracts/scope.ts';
import type { DockerLauncher } from '../../src/launcher/docker.ts';
import type { ProviderSlots } from '../../src/launcher/slots.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { goalKey, workflowKey } from '../../src/persistence/commands.ts';
import type { Command, CommandAuthority } from '../../src/persistence/commands.ts';
import type { ResolveEffect } from '../../src/persistence/effects.ts';
import { scopeKey, scopeParts, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionBroker, ConnectionPool } from '../../src/persistence/postgres.ts';
import { NO_BRAIN } from '../../src/brain/activity.ts';
import { createReasoningActivity } from '../../src/reasoning/activity.ts';
import { createProductionReasoning } from '../../src/reasoning/root.ts';
import type { BrainPorts } from '../../src/reasoning/root.ts';
import { launcherTool, ROUTES } from '../../src/reasoning/routes.ts';
import { LaunchArguments, parseTurn } from '../../src/reasoning/store.ts';
import { reasoningActivities } from '../../src/temporal/activities.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { reduce } from '../../src/temporal/workflows/protocol.ts';
import type { ReasoningAnchor, Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { callback, critic, decisionAuthority, effectAuthority, epoch, evidence, grant, grantAuthority, hash,
  model, organization, owner, planAuthority, planningMetadata, session, tool, worker } from '../contracts/fixtures.ts';
import { fixtureReview, seedPlanCritique } from '../fixtures/critique.ts';
import { fixtureDispatchCheck, fixtureEffectsPolicy, provision, resolveFixtureIdentity, seedFixtureIdentity, storeEffectGrant, storeGrant } from './pg-fixture.ts';
import { publishSkillVersion } from '../../src/persistence/skill-versions.ts';
import { reconcileTaskResource } from '../../src/persistence/effects.ts';
import { environmentId, fields, goalFor } from './temporal-fixture.ts';

const early = '2026-01-01T00:00:00Z';
const future = '2999-01-01T00:00:00Z';
const repo = 'example-repo';
const commit = 'a'.repeat(40);
const pin = { manifestId: 'reasoning-launcher-codex', manifestVersion: 'launcher-v1', argumentSchemaVersion: 'reasoning-args-v1',
  capabilityId: 'reasoning-launcher-codex', purpose: 'reasoning-launch', destination: 'codex' };
const access = { purpose: 'command', action: 'read' } as const;
const digests = { effectiveConfigDigest: hash, grantSnapshotDigest: hash, budgetPolicyDigest: hash };
export const proofText = (goalId: string) => `Stub evidence for ${goalId}`;

export async function seedReasoningScope(admin: ConnectionPool, scope: Product, journal?: DenialAuthority) {
  const authenticate = createTrustedAdapter((role: 'owner' | 'worker') => role === 'owner'
    ? session(owner, scope, 'owner') : { ...session(worker, scope, 'service'), channel: 'worker' });
  const ownerContext = authenticate('owner');
  const workerContext = authenticate('worker');
  const manifest: ToolManifest = { ...tool, workspace: scope, manifestId: pin.manifestId, manifestVersion: pin.manifestVersion,
    argumentSchemaVersion: pin.argumentSchemaVersion, approvalClass: 'read_only', destination: pin.destination,
    capability: { ...tool.capability, capabilityId: pin.capabilityId, purpose: pin.purpose,
      resource: { kind: 'tool', resourceId: pin.manifestId, scope } } };
  const claude = launcherTool('claude');
  const challengerManifest: ToolManifest = { ...manifest, manifestId: claude.manifestId, destination: claude.destination, capability: { ...manifest.capability,
    capabilityId: claude.capabilityId, resource: { ...manifest.capability.resource, resourceId: claude.manifestId } } };
  const router = launcherTool('openrouter');
  const investigatorManifest: ToolManifest = { ...manifest, manifestId: router.manifestId, destination: router.destination,
    capability: { ...manifest.capability, capabilityId: router.capabilityId, exportAllowed: true,
      resource: { ...manifest.capability.resource, resourceId: router.manifestId } } };
  const wrong: ToolManifest = { ...tool, workspace: scope, manifestId: 'g2-alternate-reader', approvalClass: 'read_only',
    capability: { ...tool.capability, resource: { kind: 'tool', resourceId: 'g2-alternate-reader', scope } } };
  await provision(admin, async sql => {
    for (const parent of [organization, { ...organization, workspaceId: scope.workspaceId }, scope]) {
      await sql.query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING', scopeParts(parent));
    }
    for (const context of [ownerContext, workerContext]) {
      const { principal } = context;
      await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$3,$4,$5,ARRAY['command','jobs','dispatch','knowledge','reason','execution','verify'],ARRAY['read','export','goal_read','command','jobs','dispatch','finance'])
        ON CONFLICT (scope_id,principal_id,actor_id) DO NOTHING`,
      [scopeKey(scope), principal.subject.principalId, principal.subject.actorId, principal.role, epoch]);
      await seedFixtureIdentity(sql, context);
    }
    for (const entry of [manifest, challengerManifest, investigatorManifest, wrong]) {
      const key = [scopeKey(scope), entry.manifestId, entry.manifestVersion];
      await sql.query('INSERT INTO v2.tool_manifests VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING', [...key, canonicalDigest(entry), entry]);
      await sql.query('INSERT INTO v2.tool_enablement VALUES ($1,$2,$3,true) ON CONFLICT DO NOTHING', key);
    }
  });
  // The historical migration rehearsal seeds Goals before the registry exists.
  const registry = await withConnection(admin, sql => sql.query("SELECT to_regclass('v2.skill_versions') AS name"));
  if (registry.rows[0]?.name) await publishSkillVersion(admin, scope, hash);
  return { scope, ownerContext: await resolveFixtureIdentity(admin, ownerContext, journal),
    workerContext: await resolveFixtureIdentity(admin, workerContext, journal), manifest, challengerManifest, investigatorManifest, wrong,
    effectPolicy: fixtureEffectsPolicy(admin, journal), journal };
}

type FixtureScope = Awaited<ReturnType<typeof seedReasoningScope>>;

export function reasoningFixtureBrain(scope: Product, goalId: string): Brain {
  return { version: 1, kind: 'product', scope, brainId: goalId + '-brain', ownerPrincipalId: worker.principalId, keyId: randomUUID() };
}

export async function reasoningFixture(admin: ConnectionPool, broker: ConnectionBroker, bindings: FixtureScope, goalId: string,
  { approved = false, wrongTool = false, critique = false, investigator = false, envelopeRevision = 2, startSequence, orderState, legacyManifest,
    window = `${goalId}-window`, reconcileAdmission, production, workerEntry, alternateModel }: {
    alternateModel?: PlanVersion['pinnedModels'][number];
    approved?: boolean; wrongTool?: boolean; critique?: boolean; investigator?: boolean; envelopeRevision?: number;
    legacyManifest?: 'verified' | 'mismatch';
    startSequence?: number; orderState?: Snapshot; window?: string;
    reconcileAdmission?: CommandAuthority['reconcileAdmission'];
    production?: { artifactAccess: Omit<GoalArtifactAccess, 'recovery'>; text?: string; evidence?: ScopedEvidence[] };
    // `keys`: artifacts sealed under another key ID (a cited company artifact) open with that key, as the production
    // key resolver does; every other key ID opens with `encryptionKey`.
    workerEntry?: { environmentId: string; encryptionKey: Buffer; keys?: Readonly<Record<string, Buffer>> };
  } = {}) {
  const { scope, ownerContext, workerContext } = bindings;
  const { effectPolicy } = bindings;
  const path = { scope, goalId };
  const keys = [...goalKey(path)];
  const encryptionKey = workerEntry?.encryptionKey ?? randomBytes(32);
  const encryption = new ArtifactEncryption(keyId => Promise.resolve(
    workerEntry?.keys && Object.hasOwn(workerEntry.keys, keyId) ? workerEntry.keys[keyId]! : encryptionKey));
  const content = Buffer.from(production?.text ?? proofText(goalId));
  const ref = { evidenceId: 'proof', revision: 1, digest: sha256(content) };
  const brain = reasoningFixtureBrain(scope, goalId);
  const { brainId } = brain;
  const source: Source = { version: 1, scope, brainId, sourceId: goalId + '-source', sourceRevision: commit, aclRevision: 1,
    collectorPrincipalId: worker.principalId, observedAt: early, digest: ref.digest };
  const doc: Document = { version: 1, scope, brainId, documentId: goalId + '-document', classification: 'private',
    digest: ref.digest, source, freshUntil: future };
  const role = critique ? 'challenger' : investigator ? 'investigator' : 'supervisor';
  const route = ROUTES[role];
  const requested = { provider: route.provider, model: route.model, family: route.family };
  const manifest = critique ? bindings.challengerManifest : investigator ? bindings.investigatorManifest
    : wrongTool ? bindings.wrong : bindings.manifest;
  const planPath = { ...path, planId: critique ? 'critique-launch-envelope' : approved ? 'approved-fixture' : 'preplan-fixture' };
  const taskPath = { ...planPath, taskId: 'read-proof' };
  const modelGrant = { ...grant(worker, manifest.capability, goalId + '-tool', scope), kind: 'direct' as const, expiresAt: future };
  const base = planAuthority();
  const approvalGrant = { ...grant(owner, { ...base.plan.tasks[0]!.allowedActions[0]!.capability,
    capabilityId: base.plan.approvalCapabilityId, action: 'approve', purpose: 'owner-review', exportAllowed: false,
    resource: { ...planPath, kind: 'approval', resourceId: planPath.planId, taskId: null },
  }, goalId + '-approve', scope), kind: 'direct' as const, expiresAt: future };
  const grants = { ...grantAuthority([approvalGrant, modelGrant]), denyWatermark: 0, replayedDenyWatermark: 0 };
  const input = { scope, brain: brainId, ref };
  const origin: Origin = { kind: 'file', repositoryId: repo,
    installationId: 'fixture-app', sourceRevision: commit, locator: 'proof.txt' };
  const artifact = { evidence: input, origin, keyId: brain.keyId, bytes: content, documents: [{ document: doc, revision: 1 }] };
  const decrypt = encryption.open.bind(encryption);
  const baseArgs = LaunchArguments.parse({ role, snapshot: {
    repositoryId: repo, commit, files: [{ path: 'proof.txt', digest: ref.digest }],
  }, input, evidence: production?.evidence ?? [], grantEpoch: epoch, previous: null });
  const action = { capability: manifest.capability,
    grant: { grantId: modelGrant.grantId, revision: modelGrant.revision, revokeEpoch: modelGrant.revokeEpoch },
    argumentsDigest: canonicalDigest(baseArgs),
    tool: { manifestId: manifest.manifestId, manifestVersion: manifest.manifestVersion, manifestHash: canonicalDigest(manifest),
      destination: manifest.destination, argumentSchemaVersion: manifest.argumentSchemaVersion } };
  const tasks = [{ ...base.plan.tasks[0]!, path: taskPath, repositoryId: repo, baseRevision: commit,
    allowedPaths: ['proof.txt'], allowedActions: [action], evidence: [ref] }];
  const envelope: PlanVersion = { ...base.plan, path: planPath, revision: envelopeRevision, pinnedModels: [requested, critic, ...(alternateModel ? [alternateModel] : [])], evidence: [ref], tasks,
    planning: planningMetadata({ requestedBy: base.plan.requestedBy, tasks, evidence: [ref] }, workerEntry?.environmentId ?? environmentId, requested) };
  const callbackAt = (revision: number) => ({ ...callback({ ...base, plan: envelope, revision }), callbackId: `${goalId}-callback`, expiresAt: future });
  const resolvePlanDigests: CommandAuthority['resolvePlanDigests'] = (_context, planPath) => {
    const review = fixtureReview(planPath);
    return Promise.resolve({ ...digests, ...(review && { review }) });
  };
  const origins = new Map<string, Origin>([[canonicalDigest(input), origin]]);
  const recovery: GoalArtifactAccess['recovery'] = { pool: admin,
    origin: (_context, _path, evidence) => Promise.resolve(origins.get(canonicalDigest(evidence))) };
  const artifactAccess = production && { ...production.artifactAccess, recovery };
  const commands = new Commands(broker, {
    ...(production && { goalArtifacts: { pool: admin, encryption, resolve: () => Promise.resolve([artifact]) } }),
    resolveDecision: (_context, _id, live) => Promise.resolve({
      ...decisionAuthority(live, callbackAt(live.revision)), grants, approvalId: goalId + '-decision',
      authorization: { capability: approvalGrant.capability, grant: { grantId: approvalGrant.grantId,
        revision: approvalGrant.revision, revokeEpoch: approvalGrant.revokeEpoch } },
    }),
    reviewExecution: () => Promise.resolve('eligible'),
    authorizeAdmission: () => Promise.resolve(approvalGrant), resolvePlanDigests,
    resolveReplan: () => Promise.reject(new Error('fixture replan unavailable')),
    bindAnswer: (_context, _path, control) => Promise.resolve(control.answer.evidenceId === evidence.evidenceId),
    reconcileLifecycle: (_context, _path, control) => Promise.resolve(control.evidence.evidenceId === evidence.evidenceId),
    ...(reconcileAdmission ? { reconcileAdmission } : {}),
  });
  const artifactReader = new ArtifactEvidenceReader(decrypt);
  const collector = artifactAccess ? goalArtifactCollector(broker, decrypt, artifactAccess)
    : new ContextCollector(broker, { read: 'knowledge', export: 'knowledge' }, (...request) => {
      const [, , evidence] = request;
      const source = origins.get(canonicalDigest(evidence));
      return source ? registeredEvidence([{
        binding: { path, evidence, origin: source, adapterId: 'pg-artifact', read: null, export: null },
        reader: artifactReader,
      }])(...request) : Promise.resolve(undefined);
    }, () => {});
  const store = new ReasoningStore(broker, workerContext, collector, encryption, brain.keyId);
  const order = new GoalOrder(broker, workerContext, scope, commands);
  const snapshot: Snapshot = orderState ?? { goal: workflowKey(environmentId, path), reasoningQueue: '', lineage: randomUUID(),
    cursor: { sequence: 0, token: null }, phase: 'intake', wait: null, admission: false, reasoning: false,
    pausedFrom: null, fence: false, pending: null, wake: 0 };
  const anchor = (): ReasoningAnchor => ({ ref: { goal: snapshot.goal, lineage: snapshot.lineage ?? assert.fail() }, cursor: snapshot.cursor });
  const project = async () => {
    for (;;) {
      const pending = await order.poll(anchor());
      if (pending.kind === 'idle') return;
      if (pending.kind !== 'event') assert.fail('fixture fenced');
      const next = reduce(snapshot, pending.control);
      const committed = await order.commit({ ref: anchor().ref, before: snapshot.cursor, pending,
        phase: next.phase, wait: next.wait, admission: next.admission });
      if (committed.kind !== 'ok') assert.fail('fixture fenced');
      Object.assign(snapshot, next, { cursor: committed.cursor });
    }
  };
  const sequence = startSequence ?? (approved ? 5 : 2);
  const start: Command = { ...fields(path, 'start', sequence - 1), kind: 'goal_control',
    control: approved ? { kind: 'start_approved_reasoning' } : { kind: 'start_reasoning', question: 'What does the proof establish?' } } as const;
  const create = { ...fields(path, 'create', 0), kind: 'create_goal', goal: { ...goalFor(path), ...(workerEntry && { environmentId: workerEntry.environmentId }) } } as const;
  const publish = { ...fields(path, 'plan', 1), kind: 'publish_plan', plan: envelope } as const;
  const approve = { ...fields(path, 'approve', 2), kind: 'record_decision', callback: callbackAt(2) } as const;

  await provision(admin, async sql => {
    const k = [keys[0], brainId];
    await sql.query('INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)',
      [...k, brain.ownerPrincipalId, brain.keyId, brain]);
    await sql.query('INSERT INTO v2.sources VALUES ($1,$2,$3,$4,1,$5)', [...k, source.sourceId, commit, source]);
    await sql.query(`INSERT INTO v2.documents
      (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
      VALUES ($1,$2,$3,$4,$5,1,1,$6,$7,1)`, [...k, doc.documentId, source.sourceId, commit, future, doc]);
    for (const actor of [worker, ownerContext.principal.subject]) {
      await sql.query('INSERT INTO v2.source_acl VALUES ($1,$2,$3,$1,$4,$5,1,true)', [...k, source.sourceId, actor.principalId, actor.actorId]);
      await sql.query('INSERT INTO v2.document_acl VALUES ($1,$2,$3,$1,$4,$5,1,true)', [...k, doc.documentId, actor.principalId, actor.actorId]);
    }
    if (!production) {
      const ciphertext = await encryption.seal(brain.keyId, content, { scope, brainId, reference: ref });
      await sql.query("INSERT INTO v2.artifacts VALUES ($1,$2,'proof',1,$3,$4,$5)", [...k, ref.digest, ciphertext, brain.keyId]);
      await sql.query("INSERT INTO v2.artifact_documents VALUES ($1,$2,'proof',1,$1,$2,$3,$4,$5,1)", [...k, doc.documentId, commit, ref.digest]);
    }
    await storeGrant(sql, modelGrant, ownerContext);
    await storeGrant(sql, approvalGrant, ownerContext);
    const verification = manifest.capability.purpose === 'verify';
    if (!verification) await storeEffectGrant(sql, ownerContext, workerContext, 'effect.preplan_read', manifest.capability.resource, 'reason');
    await storeEffectGrant(sql, ownerContext, workerContext, 'effect.dispatch', manifest.capability.resource, verification ? 'verify' : 'execution');
    await storeEffectGrant(sql, ownerContext, workerContext, 'effect.reconcile', reconcileTaskResource(taskPath), 'execution');
  });

  async function bindTurn(ordinal = 0, requestDigest?: string,
    continuation?: { sequence: number; previous: typeof ref; answer: ScopedEvidence }) {
    const turnSequence = continuation?.sequence ?? sequence;
    const args = LaunchArguments.parse({ ...baseArgs,
      ...(continuation && { previous: continuation.previous, evidence: [...baseArgs.evidence, continuation.answer] }),
      ...(requestDigest && { critiqueRequestDigest: requestDigest }) });
    const boundAction = { ...action, argumentsDigest: canonicalDigest(args) };
    const boundPlanPath = continuation ? { ...planPath, planId: 'continuation-launch-envelope' } : planPath;
    const boundTaskPath = { ...boundPlanPath, taskId: taskPath.taskId };
    const boundTasks = envelope.tasks.map(task => ({ ...task, path: boundTaskPath, allowedActions: [boundAction] }));
    const plan = requestDigest || continuation ? { ...envelope, path: boundPlanPath, tasks: boundTasks,
      // The continuation has its own launch envelope. Plan revisions are unique per Goal.
      ...(continuation && { revision: turnSequence,
        planning: planningMetadata({ ...envelope, tasks: boundTasks }, workerEntry?.environmentId ?? environmentId, requested) }),
    } : envelope;
    const name = continuation ? `${goalId}-continue` : `${goalId}-${ordinal}`;
    const run = { ...boundTaskPath, executionRunId: name + '-run' };
    const sample = effectAuthority({ ...base, plan, revision: turnSequence }, null);
    const isolation = { ...sample.isolation, scope, repositoryId: repo, worktreeId: name + '-tree', leaseId: name + '-lease' };
    const invocationId = name + '-invocation';
    const intent = { ...sample.recordedIntent, path: run, approvedAction: boundAction, logicalActionId: name + '-action', expectedRevision: turnSequence };
    const attempt = { version: 1, path: run, logicalActionId: intent.logicalActionId, sequence: 1,
      deliveryAttemptId: name + '-attempt', recordedAt: early };
    const turn = parseTurn({ args, attempt, intent, invocation: { version: 1, invocationId, scope, costCenterId: scope.productId,
      brainId, work: { kind: 'execution', run, deliveryAttemptId: attempt.deliveryAttemptId, fixRoundId: intent.fixRoundId },
      issueId: null, agentRole: role, phase: critique ? 'critique' : 'plan', traceId: name, correlationId: name, requested,
      route: route.ledger, billingAccountId: 'fixture', reservedAt: early } });
    if (!approved && ordinal === 0) {
      await withConnection(admin, async sql => {
        await sql.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
          VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...keys, plan.path.planId, plan.revision, planDigest(plan), plan, planBytes(plan)]);
        await sql.query('INSERT INTO v2.plan_tasks VALUES ($1,$2,$3,$4)', [...keys, plan.path.planId, run.taskId]);
      });
    }
    await provision(admin, async sql => {
      await sql.query('INSERT INTO v2.execution_bindings VALUES ($1,$2,$3,$4,$5,$6,$7)',
        [keys[0], isolation.queueId, isolation.credentialId, isolation.repositoryId, isolation.worktreeId, isolation.leaseId, isolation]);
      if (ordinal === 0) await sql.query('INSERT INTO v2.reasoning_requests VALUES ($1,$2,$3,$4)', [...keys, turnSequence, turn]);
      else await sql.query('INSERT INTO v2.reasoning_retries VALUES ($1,$2,$3,$4,$5)', [...keys, sequence, ordinal, turn]);
    });
    await broker.run(workerContext, access, async sql => {
      const runKeys = [...keys, run.planId, run.taskId, run.executionRunId];
      const lease = { ...sample.lease, path: run, leaseId: isolation.leaseId, worktreeId: isolation.worktreeId,
        acquiredAt: early, expiresAt: new Date(Date.now() + 300_000).toISOString() };
      await sql.query('INSERT INTO v2.executions VALUES ($1,$2,$3,$4,$5,$6)',
        [...runKeys, { ...sample.execution, path: run, isolation, invocationId, requestedModel: requested, servedModel: null }]);
      await sql.query('INSERT INTO v2.leases VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)',
        [...runKeys, lease.worktreeId, lease.leaseId, lease.epoch, lease.scopeEpoch, lease.state, lease.expiresAt, lease]);
    });
    return turn;
  }

  const provisionArtifact = async (overrides: Partial<Parameters<typeof provisionGoalArtifact>[2]> = {}) => {
    const item = { ...artifact, path, ...overrides };
    await provisionGoalArtifact(admin, encryption, item);
    origins.set(canonicalDigest(item.evidence), item.origin);
  };

  async function begin() {
    await commands.execute(ownerContext, create);
    await project();
    if (approved) {
      if (legacyManifest) {
        const [entry] = await collector.use(ownerContext, path, [input], 'citation', new AbortController().signal, provenanceManifest);
        assert.ok(entry);
        envelope.planning.provenance = [legacyManifest === 'verified' ? entry : { ...entry, provenanceDigest: sha256('wrong origin') }];
      }
      await seedPlanCritique(admin, ownerContext, envelope);
      await commands.execute(ownerContext, publish);
      await project();
      await commands.execute(ownerContext, { ...approve, callback: callbackAt(2) });
      await project();
      assert.equal(await order.admit(anchor()), 'ok');
      await project();
    }
    const turn = await bindTurn();
    await commands.execute(ownerContext, start);
    await project();
    return turn;
  }
  const effectFacts = (watermark: number): Awaited<ReturnType<ResolveEffect>> => ({
    currentRepositoryRevision: commit, currentRisk: 'low', budgetAuthorized: true,
    grants: { ...grants, denyWatermark: watermark, replayedDenyWatermark: watermark },
  });
  const resolve: ResolveEffect = async () => effectFacts((await bindings.journal?.head())?.sequence ?? 0);
  const runtime = async (launcher: DockerLauncher, slots: ProviderSlots, root: string, overrides: Partial<Parameters<typeof createReasoningActivity>[0]> = {}) =>
    createReasoningActivity({ store, broker, launcher, slots, root, window, resolveEffect: resolve, effectPolicy,
      resolvePlanDigests, requirements: () => Promise.resolve({ acceptance: [], contracts: [] }),
      recipient: () => worker, v1Permit: () => Promise.resolve(() => {}), notify: () => Promise.resolve(), brain: NO_BRAIN, ...overrides });
  const productionRuntime = (launcher: DockerLauncher, slots: ProviderSlots, root: string, brainPorts: BrainPorts,
    apiTurn: NonNullable<Parameters<typeof createReasoningActivity>[0]['apiTurn']>) => {
    assert.ok(artifactAccess);
    return createProductionReasoning({ broker, context: workerContext, encryption, keyId: brain.keyId, commands,
      artifactAccess, brainPorts, launcher, slots, root, window, apiTurn,
      resolveEffect: resolve, effectPolicy, resolvePlanDigests, requirements: () => Promise.resolve({ acceptance: [], contracts: [] }),
      recipient: () => worker, v1Permit: () => Promise.resolve(() => {}), notify: () => Promise.resolve() });
  };
  const registerArtifact = (target: GoalPath = path) => provision(admin, sql => registerGoalArtifact(sql, target, input, origin));
  const execute = (command: Command) => commands.execute(ownerContext, command);
  const appendPlanningUsage = (revision: number) => {
    const instant = new Date().toISOString();
    const recordId = `${goalId}-background-usage`;
    return execute({ ...fields(path, 'usage', revision), kind: 'append_usage', record: {
      kind: 'reservation', version: 1, recordId, recordedAt: instant,
      invocation: { version: 1, invocationId: recordId, scope, costCenterId: scope.productId,
        brainId: null, work: { kind: 'planning', goalId, planningWorkId: recordId },
        issueId: null, agentRole: 'supervisor', phase: 'plan', traceId: recordId, correlationId: recordId,
        requested: model, route: 'codex_cli', billingAccountId: 'fixture', reservedAt: instant },
    } });
  };
  const run = async (reason: Awaited<ReturnType<typeof runtime>>, input = anchor()) => {
    const env = new MockActivityEnvironment();
    const activities = reasoningActivities(order, reason, fixtureDispatchCheck(snapshot));
    return input.turn ? env.run(activities.runRecoveryTurn, { ref: input.ref, cursor: input.cursor }, input.turn)
      : env.run(activities.reason, input);
  };
  const dbState = (attempt: string) => withConnection(admin, async sql => {
    const start = (await sql.query(`SELECT started_at IS NOT NULL AS started FROM v2.delivery_attempts
      WHERE scope_id=$1 AND goal_id=$2 AND attempt_id=$3`, [...keys, attempt])).rows[0]?.started;
    const statuses = (await sql.query(`SELECT status FROM v2.effect_receipts
      WHERE scope_id=$1 AND goal_id=$2 AND attempt_id=$3 ORDER BY sequence`, [...keys, attempt])).rows.map(row => row.status);
    return { start, statuses };
  });
  // Only after a DB-only case has finished, retire its stub's remaining claim.
  const retireClaim = () => withConnection(admin, async sql => {
    await sql.query(`UPDATE v2.reasoning_segments SET status='reconciled'
      WHERE (scope_id,goal_id)=($1,$2) AND status='running'`, keys);
  });
  return { path, scope, keys, ownerContext, workerContext, plan: envelope, sequence, window, input, collector, commands, store, order, snapshot,
    resolvePlanDigests, retireClaim, effectPolicy, effectFacts, artifact, prePlan: !approved,
    create, publish, approve, start, anchor, begin, bindTurn, project, resolve, runtime, productionRuntime, registerArtifact, provisionArtifact, origin, decrypt, encryption,
    run, execute, appendPlanningUsage, dbState };
}

export async function openWindow(admin: ConnectionPool, scope: Product, window: string, lane: 'g2' | 'g3' = 'g2') {
  await provision(admin, async sql => {
    await sql.query(`INSERT INTO v2.reasoning_windows
      (scope_id,window_id,starts_at,ends_at,max_calls,openrouter_cap_micros,lane)
      VALUES ($1,$2,statement_timestamp(),statement_timestamp()+interval '5 minutes',$3,$4,$5)`,
    [scopeKey(scope), window, lane === 'g3' ? 20 : 10, lane === 'g3' ? 5_000_000 : 0, lane]);
  });
}

export async function closeWindow(admin: ConnectionPool, scope: Product, window: string) {
  await withConnection(admin, sql => sql.query(`UPDATE v2.reasoning_windows SET ends_at=LEAST(ends_at,clock_timestamp())
    WHERE scope_id=$1 AND window_id=$2`, [scopeKey(scope), window]));
}
