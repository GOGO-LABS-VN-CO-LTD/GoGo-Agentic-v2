import assert from 'node:assert/strict';
import { fork } from 'node:child_process';
import { randomBytes, randomInt } from 'node:crypto';
import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Context } from '@temporalio/activity';
import { workerExternalDigest } from '../../src/brain/executions.ts';
import { Client } from '@temporalio/client';
import proto from '@temporalio/proto';
import { z } from 'zod';
import type { Origin } from '../../src/context/collection.ts';
import type { DecisionNeed } from '../../src/context/assessment.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { GrantRef } from '../../src/contracts/expansion.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { PolicyRequest } from '../../src/contracts/policy.ts';
import { EvidenceRefSchema, sameScope } from '../../src/contracts/scope.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import type { OrdinaryReasoningWorkerDeployment } from '../../src/entry/reasoning-worker-config.ts';
import { DockerLauncher, dockerClient } from '../../src/launcher/docker.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { PostgresBrainAudit } from '../../src/persistence/brain-audit.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { recordOrigin } from '../../src/persistence/brain-snapshots.ts';
import { Commands, workflowKey } from '../../src/persistence/commands.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import type { ResolveEffect } from '../../src/persistence/effects.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { postgresPool, scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { openRouterTurn } from '../../src/reasoning/api-turn.ts';
import { ROUTES } from '../../src/reasoning/routes.ts';
import { ReasoningStore } from '../../src/reasoning/store.ts';
import type { GoalArtifact, GoalArtifactAccess } from '../../src/context/artifacts.ts';
import { goalArtifactCollector } from '../../src/context/artifacts.ts';
import { GoalIngress } from '../../src/temporal/ingress.ts';
import { opaqueWorkflowId, workflowQueues } from '../../src/temporal/wire.ts';
import { gogo, grant, hash, owner, worker } from '../contracts/fixtures.ts';
import { effectGrantRef, fixtureDeployment, provision, storeGrant } from './pg-fixture.ts';
import { closeWindow, openWindow, reasoningFixture, seedReasoningScope } from './reasoning-fixture.ts';
import { handoffRecipients, recipientA, verifyHandoffRestart } from './handoff-bind.ts';
import { inventoryPinPath, readBrainMaterial, writeBrainMaterial } from '../brain/reasoning-worker-brain-fixture.ts';
import { fields, namespace } from './temporal-fixture.ts';
import type { TemporalTopology } from './temporal-topology.ts';

import { br07EffectCounts, br07InputSchema, br07Markers, br07Text, leakBr07Marker, promoteBr07Evidence, readBr07Frozen,
  readBr07Ledger, recordBr07, refSpan, requireBr07Input, validateBr07 } from './br07-recorder.ts';
import type { Br07Markers, Br07Observation } from './br07-recorder.ts';

type HandoffMode = true | 'state' | 'missing-grant';
const entryScope = (handoff?: HandoffMode | false, br07 = false) => ({
  ...gogo, productId: br07 ? 'br07-worker-entry' : handoff === true ? 'handoff-bind-worker-entry'
    : handoff ? 'handoff-' + handoff + '-worker-entry' : 'reasoning-worker-entry',
});
const { environmentId } = fixtureDeployment;
const entryGoals = (handoff?: HandoffMode | false) => {
  const prefix = typeof handoff === 'string' ? 'handoff-' + handoff + '-entry' : handoff ? 'handoff-entry' : 'entry';
  return { positive: prefix + '-restart', negative: prefix + '-missing-snapshot' };
};
const window = 'worker-entry-window';
const keyId = 'worker-entry-key';
const participantId = 'builder:investigator';
const source = 'The retention period requires an Owner decision.';
const decisionRegister = '{"decisionIds":[]}';
const answerText = 'The Owner selected one week.';
const question = { questionId: 'retention', wording: 'Which retention period should we use?', options: [
  { optionId: 'week', wording: 'One week' }, { optionId: 'month', wording: 'One month' },
] };
const purposes = { read: 'reason', export: 'verify' } as const;
const access = { purpose: 'command', action: 'read' } as const;
const entry = fileURLToPath(new URL('../../src/entry/reasoning-worker.ts', import.meta.url));
const workflowId = (path: GoalPath) => opaqueWorkflowId(workflowKey(environmentId, path));
const pollType = proto.temporal.api.enums.v1.TaskQueueType;
type WorkflowHandle = ReturnType<Client['workflow']['getHandle']>;

async function completedReasoningActivity(run: WorkflowHandle, activityId: string) {
  const { events } = await run.fetchHistory();
  const scheduled = events?.find(event => event.activityTaskScheduledEventAttributes?.activityId === activityId);
  if (!scheduled?.eventId) return null;
  assert.equal(scheduled.activityTaskScheduledEventAttributes?.activityType?.name, 'runRecoveryTurn');
  const scheduledId = scheduled.eventId.toString();
  const completed = events?.find(event =>
    event.activityTaskCompletedEventAttributes?.scheduledEventId?.toString() === scheduledId);
  const startedId = completed?.activityTaskCompletedEventAttributes?.startedEventId?.toString();
  return events?.find(event => event.eventId?.toString() === startedId
    && event.activityTaskStartedEventAttributes?.scheduledEventId?.toString() === scheduledId)
    ?.activityTaskStartedEventAttributes ?? null;
}
const grantKey = (principalId: string, operation: string, resource: PolicyRequest['resource']) =>
  canonicalDigest({ principalId, operation, resource });

type Cases = Record<string, {
  decision?: DecisionNeed;
  text?: string;
  artifact: Omit<GoalArtifact, 'bytes' | 'path'>;
  origins: { evidence: GoalArtifact['evidence']; origin: Origin }[];
  answer: { ref: z.infer<typeof EvidenceRefSchema> };
  facts: Awaited<ReturnType<ResolveEffect>>;
  deliveries: Record<string, string>;
}>;

type FixtureConfig = {
  directory: string; brainDirectory: string; key: string; grants: Record<string, GrantRef>; cases: Cases;
  handoff?: HandoffMode; br07?: Br07Markers;
};

const traceRow = z.strictObject({
  scopeId: z.string(), goalId: z.string(), workflowId: z.string(), runId: z.string(),
  activityId: z.string(), attempt: z.number(), participantId: z.string(), deliveryAttemptId: z.string(), identity: z.string(),
});
const observedTrace = traceRow.extend({
  br07: br07InputSchema.optional(), leaked: br07InputSchema.optional(), promoted: br07InputSchema.optional(),
});

function journal(directory: string, key: Buffer) {
  return new FileDenialJournal(directory, join(directory, 'witness.json'), key);
}

function artifactAdapters(config: FixtureConfig, pool: ConnectionPool) {
  const scope = entryScope(config.handoff, config.br07 !== undefined);
  const encryption = new ArtifactEncryption(() => Promise.resolve(Buffer.from(config.key, 'hex')));
  const goalArtifacts: OrdinaryReasoningWorkerDeployment['goalArtifacts'] = { pool, encryption, resolve: (_context, goal) => {
    const fixture = config.cases[goal.path.goalId];
    assert.ok(sameScope(goal.path.scope, scope) && fixture);
    return Promise.resolve([{ ...fixture.artifact, bytes: Buffer.from(fixture.text ?? source) }]);
  } };
  const recovery: GoalArtifactAccess['recovery'] = { pool, origin: (_context, path, evidence) => {
    const fixture = sameScope(path.scope, scope) ? config.cases[path.goalId] : undefined;
    return Promise.resolve(fixture?.origins.find(item => canonicalDigest(item.evidence) === canonicalDigest(evidence))?.origin);
  } };
  return { goalArtifacts, recovery };
}

function bindings(config: FixtureConfig) {
  const decisions = config.cases;
  const grant: OrdinaryReasoningWorkerDeployment['grant'] = (context, request) =>
    Promise.resolve(config.grants[grantKey(context.principal.subject.principalId, request.operation, request.resource)]);
  const commands: CommandAuthority = {
    resolvePlanDigests: () => Promise.resolve({ effectiveConfigDigest: hash, grantSnapshotDigest: hash, budgetPolicyDigest: hash }),
    resolveDecision: () => Promise.reject(new Error('worker_entry_approval_unprovisioned')),
    resolveReplan: () => Promise.reject(new Error('worker_entry_replan_unprovisioned')),
    bindAnswer: (_context, path, control) => Promise.resolve(canonicalDigest(decisions[path.goalId]?.answer.ref ?? null) === canonicalDigest(control.answer)),
  };
  return { grant, commands };
}

function readConfig(): FixtureConfig {
  const file = process.env.WORKER_ENTRY_CONFIG;
  assert.ok(file);
  return JSON.parse(readFileSync(file, 'utf8')) as FixtureConfig;
}

export function controlDeployment(config = readConfig()) {
  const { grant, commands } = bindings(config);
  const uri = process.env.FIXTURE_PROVISION_DB;
  assert.ok(uri);
  const { goalArtifacts, recovery } = artifactAdapters(config, postgresPool(uri, 1));
  return {
    policy: fixtureDeployment, scope: entryScope(config.handoff, config.br07 !== undefined), workerCredential: worker.principalId,
    journal: journal(config.directory, Buffer.from(config.key, 'hex')),
    verifyWorker: credential => {
      assert.equal(credential, worker.principalId);
      return Promise.resolve({ channel: 'worker', externalId: credential, sessionId: 'worker-entry-service' });
    },
    grant, commands, goalArtifacts, recovery,
  } satisfies { recovery: GoalArtifactAccess['recovery'] } & Pick<OrdinaryReasoningWorkerDeployment, 'policy' | 'journal' | 'scope' | 'workerCredential' | 'verifyWorker' | 'grant' | 'commands' | 'goalArtifacts'>;
}

// Loaded by the production entry in each child. Only OpenRouter's HTTP transport is substituted.
export function integrationDeployment(): OrdinaryReasoningWorkerDeployment {
  const config = readConfig();
  const identity = process.env.V2_REASONING_IDENTITY;
  assert.ok(identity);
  const key = Buffer.from(config.key, 'hex');
  const { directory, cases: decisions } = config;
  const control = controlDeployment(config);
  const { scope } = control;
  const { positive } = entryGoals(config.handoff);
  const apiTurn = openRouterTurn('fixture-key', (_url, init) => {
    const { info } = Context.current();
    assert.ok(info.workflowExecution);
    const { workflowId: id, runId } = info.workflowExecution;
    const goalId = Object.keys(decisions).find(goalId => workflowId({ scope, goalId }) === id);
    assert.ok(goalId);
    const fixture = decisions[goalId];
    const deliveryAttemptId = fixture?.deliveries[identity];
    // Record even an unexpected call, including a regression on the rejected Goal.
    const identityRow = {
      scopeId: scopeKey(scope), goalId, workflowId: id, runId, activityId: info.activityId, attempt: info.attempt,
      participantId, deliveryAttemptId: deliveryAttemptId ?? 'unexpected-provider-call', identity,
    };
    let observation;
    try {
      if (config.br07 && goalId === positive) {
        appendFileSync(join(directory, 'br07-legacy.jsonl'), JSON.stringify(identityRow) + '\n');
        assert.equal(typeof init?.body, 'string');
        const body = init?.body as string;
        observation = { br07: recordBr07(body, config.br07),
          leaked: recordBr07(leakBr07Marker(body, config.br07.marker), config.br07),
          promoted: recordBr07(promoteBr07Evidence(body), config.br07) };
      }
    } finally {
      appendFileSync(join(directory, 'model.jsonl'), JSON.stringify({ ...identityRow, ...observation }) + '\n');
    }
    assert.ok(fixture && deliveryAttemptId && goalId === positive && (!config.handoff || identity === 'entry-a'));
    assert.equal(typeof init?.body, 'string');
    const request = z.object({ messages: z.array(z.object({ content: z.string() })).min(1) })
      .parse(JSON.parse(init?.body as string));
    const prompt = z.object({ evidence: z.array(z.object({ ref: EvidenceRefSchema, text: z.string() })) })
      .parse(JSON.parse(request.messages[0]!.content));
    const ref = fixture.artifact.evidence.ref;
    const text = fixture.text ?? source;
    assert.deepEqual(prompt.evidence, identity === 'entry-a' ? [{ ref, text }]
      : [{ ref, text }, { ref: fixture.answer.ref, text: answerText }]);
    const reply = identity === 'entry-a' && !config.handoff ? { kind: 'question', citations: [ref], question }
      : { kind: 'proposal', citations: [ref], summary: 'The decision register has been reviewed.',
        claims: [{ kind: 'verified_fact', statement: source, quote: source, citation: ref }] };
    return Promise.resolve(Response.json({
      id: `model-${scope.productId}-${deliveryAttemptId}`, model: ROUTES.investigator.model, usage: { cost: 0.00042 },
      choices: [{ message: { content: JSON.stringify(reply) } }],
    }));
  });
  return {
    ...control,
    // #576: a valid G8 binding for both processes. The `direct` turns of these cases finish before any route is
    // resolved, so the broker and ingress sockets are never dialled.
    brain: readBrainMaterial(config.brainDirectory),
    assignments: (path, participant) => Promise.resolve(Object.hasOwn(decisions, path.goalId)
      && participant.kind === 'builder' && participant.role === 'investigator' ? worker : undefined),
    reasoning: {
      apiTurn, root: directory, window, keyId,
      encryption: new ArtifactEncryption(() => Promise.resolve(key)),
      slots: new ProviderSlots(join(directory, 'slots.sqlite')),
      launcher: new DockerLauncher(config.br07 ? () => {
        const { info } = Context.current();
        appendFileSync(join(directory, 'launches.jsonl'), JSON.stringify(info.workflowExecution) + '\n');
        return Promise.reject(new Error('BR-07 unexpected launcher call'));
      } : dockerClient('/usr/bin/docker', 'unix://' + join(directory, 'docker.sock')), {
        image: '', egressImage: '', operatorHome: directory, daemonId: '', egressPrefix: 'worker-entry',
        credentialState: join(directory, 'credentials'),
      }),
      artifactAccess: {
        recovery: control.recovery, purposes, consent: (_context, path) => Promise.resolve(Object.hasOwn(decisions, path.goalId)),
        receipt: receipt => appendFileSync(join(directory, 'evidence-denials.jsonl'), JSON.stringify(receipt) + '\n'),
      },
      effectGrant: (context, { operation, resource, purpose }) => Promise.resolve(
        operation === 'effect.dispatch' || operation === 'effect.preplan_read' || operation === 'effect.reconcile'
          ? effectGrantRef(context, operation, resource, purpose) : undefined),
      resolveEffect: (_context, intent) => {
        const fixture = decisions[intent.path.goalId];
        assert.ok(fixture);
        return Promise.resolve(fixture.facts);
      },
      resolvePlanDigests: control.commands.resolvePlanDigests,
      requirements: () => Promise.resolve({ acceptance: [], contracts: [] }),
      decision: (path, questionId) => Promise.resolve(questionId === question.questionId ? decisions[path.goalId]?.decision : undefined),
      recipient: () => config.handoff ? recipientA : worker,
      v1Permit: () => Promise.resolve(null),
      notify: event => {
        appendFileSync(join(directory, 'notices.jsonl'), JSON.stringify(event) + '\n');
        return Promise.resolve();
      },
    },
  };
}

function child(t: TestContext, file: string, env: NodeJS.ProcessEnv) {
  const process = fork(file, [], { execArgv: ['--import', 'tsx'], env, silent: true });
  let stderr = '';
  process.stderr?.setEncoding('utf8').on('data', (chunk: string) => { stderr += chunk; });
  process.stdout?.resume();
  const closed = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve, reject) => {
    process.once('error', reject);
    process.once('close', (code, signal) => { resolve({ code, signal }); });
  });
  function running() {
    if (process.exitCode !== null || process.signalCode !== null) {
      assert.fail('Worker exited before expected work. ' + stderr);
    }
  }
  function stop() {
    if (process.exitCode === null && process.signalCode === null) process.kill('SIGKILL');
    return closed;
  }
  t.after(async () => { await stop(); });
  return { running, stop, closed, stderr: () => stderr };
}

async function writePreloads(directory: string) {
  const normal = join(directory, 'deployment.mjs');
  const incomplete = join(directory, 'incomplete-deployment.mjs');
  // #576 F-02: resolve the entry's inventory-pin module to the test reader, in this child only.
  const hooks = join(directory, 'inventory-pin-hooks.mjs');
  const url = (path: string) => new URL(path, import.meta.url).href;
  await writeFile(hooks, `const target = ${JSON.stringify(url('../../src/persistence/brain-inventory-pin.ts'))};
const parent = ${JSON.stringify(url('../../src/entry/reasoning-worker-brain.ts'))};
const replacement = ${JSON.stringify(url('./worker-entry-inventory-pin.ts'))};
export async function resolve(specifier, context, next) {
  const result = await next(specifier, context);
  return result.url === target && context.parentURL === parent ? { ...result, url: replacement, shortCircuit: true } : result;
}
`);
  const preload = `import ${JSON.stringify(import.meta.resolve('tsx'))};\n`
    + `import { register } from 'node:module';\nregister(${JSON.stringify(pathToFileURL(hooks).href)});\n`
    + `const { integrationDeployment } = await import(${JSON.stringify(import.meta.url)});\n`
    + `const { configureReasoningWorker } = await import(${JSON.stringify(new URL('../../src/entry/reasoning-worker-config.ts', import.meta.url).href)});\n`;
  await writeFile(normal, preload + 'configureReasoningWorker(integrationDeployment());\n');
  await writeFile(incomplete, preload + `const deployment = integrationDeployment();
switch (process.env.V2_REASONING_IDENTITY) {
  case 'entry-missing-port': delete deployment.assignments; break;
  case 'entry-missing-slots': delete deployment.reasoning.slots; break;
  case 'entry-missing-intake': delete deployment.goalArtifacts; break;
  case 'entry-missing-recovery': delete deployment.reasoning.artifactAccess.recovery; break;
  case 'entry-missing-brain': delete deployment.brain; break;
  case 'entry-missing-credential': delete deployment.brain.broker; break;
  // I6d 5b-1 review F-09: an installation readiness that refuses after reaching the database on the entry's pool.
  case 'entry-readiness-refused': deployment.readiness = async pool => {
    const client = await pool.connect();
    try { await client.query('SELECT 1'); } finally { client.release(); }
    throw new Error('worker_entry_readiness_refused');
  }; break;
}
configureReasoningWorker(deployment);
`);
  return { normal, incomplete };
}

function nodeOptions(file: string) {
  return [process.env.NODE_OPTIONS, '--import=' + pathToFileURL(file).href].filter(Boolean).join(' ');
}

const startupDenials = {
  'entry-missing-brain': 'reasoning_worker_brain_config_required',
  'entry-missing-credential': 'brain_credential_binding_required',
  'entry-missing-port': 'brain_port_required:assignments',
  'entry-missing-intake': 'goal_artifact_intake_required',
  'entry-missing-recovery': 'goal_artifact_recovery_required',
  'entry-missing-slots': 'reasoning_worker_port_required:slots',
} as const;
const startupDenialIdentities = Object.keys(startupDenials) as Array<keyof typeof startupDenials>;

async function startupDenial(t: TestContext, env: NodeJS.ProcessEnv, identity: keyof typeof startupDenials,
  preloads: Awaited<ReturnType<typeof writePreloads>>) {
  const worker = child(t, entry, { ...env, V2_REASONING_IDENTITY: identity, NODE_OPTIONS: nodeOptions(preloads.incomplete) });
  assert.deepEqual(await worker.closed, { code: 1, signal: null });
  assert.ok(worker.stderr().includes('Error: ' + startupDenials[identity]), worker.stderr());
}

// I6d slice 5 F-02: the entry polls only when its inventory pin names the receipt of the last confirmed restore (0135).
// The topology opens the gate without a restore, so the case points the gate at a receipt for the digest its pin names.
// Deployment approval stays unset and the receipt has no rows, so credential issuance stays dormant. The case ends by
// restoring the gate's earlier receipt and removing this one, so a later restore on this database sees no foreign pin.
async function servingInventory(t: TestContext, admin: ConnectionPool, digest: string) {
  const before = await withConnection(admin, sql => sql.query('SELECT brain_inventory_proof_id FROM v2.recovery_gate WHERE singleton'));
  const seeded = await withConnection(admin, sql => sql.query(`WITH gate AS (SELECT registry_incarnation, watermark, head
      FROM v2.recovery_gate WHERE singleton), receipt AS (
      INSERT INTO v2.brain_inventory_receipts (environment_id, inventory_digest, row_count, key_id, signature, verifier_login,
        incarnation, journal_sequence, journal_hash, challenge)
      SELECT $1, $2, 0, $3, $4, 'worker_entry_fixture', registry_incarnation, watermark, head, gen_random_uuid() FROM gate
      RETURNING proof_id)
    UPDATE v2.recovery_gate SET brain_inventory_proof_id = receipt.proof_id FROM receipt WHERE singleton
    RETURNING receipt.proof_id`, [environmentId, digest, sha256('worker-entry-receipt-key'), Buffer.alloc(64)]));
  assert.equal(seeded.rowCount, 1);
  t.after(() => withConnection(admin, async sql => {
    await sql.query('UPDATE v2.recovery_gate SET brain_inventory_proof_id = $1 WHERE singleton',
      [before.rows[0]?.brain_inventory_proof_id ?? null]);
    await sql.query('DELETE FROM v2.brain_inventory_receipts WHERE proof_id = $1', [seeded.rows[0]?.proof_id]);
  }));
}

const readBrainInventoryDigest = (brainDirectory: string) =>
  (JSON.parse(readFileSync(inventoryPinPath(brainDirectory), 'utf8')) as { inventory_digest: string }).inventory_digest;

// A well-formed stale pin: the same key and environment, the digest of an inventory the deployment no longer serves.
async function staleInventoryDenial(t: TestContext, env: NodeJS.ProcessEnv, brainDirectory: string,
  preloads: Awaited<ReturnType<typeof writePreloads>>) {
  const file = inventoryPinPath(brainDirectory);
  const pin = readFileSync(file, 'utf8');
  writeFileSync(file, JSON.stringify({ ...JSON.parse(pin) as object, inventory_digest: sha256('worker-entry-replaced-inventory') }));
  try {
    const worker = child(t, entry, { ...env, V2_REASONING_IDENTITY: 'entry-stale-inventory', NODE_OPTIONS: nodeOptions(preloads.normal) });
    // Bounded: a worker that accepted the stale pin would poll until killed.
    const outcome = await Promise.race([worker.closed, delay(45_000).then(() => 'still running' as const)]);
    assert.deepEqual(outcome, { code: 1, signal: null }, 'a stale inventory pin must stop the entry: ' + worker.stderr());
    assert.ok(worker.stderr().includes('Error: brain_inventory_stale'), worker.stderr());
  } finally {
    writeFileSync(file, pin);
  }
}

// I6d 5b-1 review F-09: with a current inventory pin, the entry runs the installation's readiness on its pool before it
// resolves its runtime or connects to Temporal; a refusing readiness stops it with that refusal and no poller.
async function readinessDenial(t: TestContext, env: NodeJS.ProcessEnv, preloads: Awaited<ReturnType<typeof writePreloads>>) {
  const worker = child(t, entry, { ...env, V2_REASONING_IDENTITY: 'entry-readiness-refused', NODE_OPTIONS: nodeOptions(preloads.incomplete) });
  // Bounded: a worker that skipped readiness would poll until killed.
  const outcome = await Promise.race([worker.closed, delay(45_000).then(() => 'still running' as const)]);
  assert.deepEqual(outcome, { code: 1, signal: null }, 'a refusing readiness must stop the entry: ' + worker.stderr());
  assert.ok(worker.stderr().includes('Error: worker_entry_readiness_refused'), worker.stderr());
}

export async function workerEntryStartupCase(t: TestContext) {
  const directory = await mkdtemp(join(tmpdir(), 'v2-worker-entry-startup-'));
  t.after(() => rm(directory, { force: true, recursive: true }));
  const file = join(directory, 'config.json');
  const config: FixtureConfig = { directory, brainDirectory: await brainMaterial(directory), key: randomBytes(32).toString('hex'),
    grants: {}, cases: {} };
  await writeFile(file, JSON.stringify(config), { mode: 0o600 });
  const preloads = await writePreloads(directory);
  const env = { ...process.env, FIXTURE_PROVISION_DB: 'postgresql://localhost:1/startup', WORKER_ENTRY_CONFIG: file };
  for (const identity of startupDenialIdentities) await startupDenial(t, env, identity, preloads);
  // A complete G8 binding passes every Brain check, including the inventory pin, and the entry stops at the next
  // input: the Temporal environment it reads only after them. No pool or Temporal connection was opened by the entry.
  const valid: NodeJS.ProcessEnv = { ...env, V2_REASONING_IDENTITY: 'entry-valid-brain', NODE_OPTIONS: nodeOptions(preloads.normal) };
  for (const name of ['V2_TEMPORAL_NAMESPACE', 'V2_TEMPORAL_ADDRESS', 'V2_REASONING_BUILD_ID', 'V2_REASONING_APP_DB']) delete valid[name];
  const worker = child(t, entry, valid);
  assert.deepEqual(await worker.closed, { code: 1, signal: null });
  assert.ok(worker.stderr().includes('Error: reasoning_worker_config_required:V2_TEMPORAL_NAMESPACE'), worker.stderr());
}

async function brainMaterial(directory: string) {
  const brain = join(directory, 'brain');
  await mkdir(brain, { mode: 0o700 });
  return writeBrainMaterial(brain, environmentId);
}

async function waitFor<T>(t: TestContext, label: string, read: () => Promise<T | null>): Promise<T> {
  const signal = AbortSignal.any([t.signal, AbortSignal.timeout(45_000)]);
  try {
    for (;;) {
      signal.throwIfAborted();
      const value = await read();
      if (value !== null) return value;
      await delay(100, undefined, { signal });
    }
  } catch (error) {
    throw new Error(label, { cause: error });
  }
}

type HandoffInputs = Omit<Parameters<typeof verifyHandoffRestart>[1], 'setBinding'>;
type HandoffCheck = (t: TestContext, inputs: HandoffInputs, grantRecipient: boolean) => Promise<void>;

export async function workerEntryCase(t: TestContext, topology: TemporalTopology, pool: ConnectionPool,
  mode: HandoffMode | 'br07' | false = false, checkHandoff?: HandoffCheck) {
  const br07 = mode === 'br07';
  const handoff = mode === 'br07' ? false : mode;
  const scope = entryScope(handoff, br07);
  const { positive, negative } = entryGoals(handoff);
  const directory = await mkdtemp(join(tmpdir(), 'v2-worker-entry-'));
  const files = { config: join(directory, 'config.json'), trace: join(directory, 'model.jsonl'),
    ...await writePreloads(directory) };
  const cleanup: Array<ReturnType<typeof child>> = [];
  t.after(async () => {
    await Promise.all(cleanup.map(worker => worker.stop()));
    await rm(directory, { force: true, recursive: true });
  });
  const config: FixtureConfig = { directory, brainDirectory: await brainMaterial(directory), key: randomBytes(32).toString('hex'),
    grants: {}, cases: {}, ...(handoff && { handoff }),
    ...(br07 && { br07: br07Markers }) };
  const key = Buffer.from(config.key, 'hex');
  const denials = journal(directory, key);
  await denials.initialize();
  await writeFile(files.trace, '');
  if (br07) await writeFile(join(directory, 'launches.jsonl'), '');
  const endpoint = topology.first;
  const client = new Client({ connection: endpoint.connection, namespace });
  const queues = workflowQueues(environmentId, scope);
  const env = {
    ...process.env,
    V2_TEMPORAL_ADDRESS: endpoint.address, V2_TEMPORAL_NAMESPACE: namespace,
    FIXTURE_PROVISION_DB: topology.provision, V2_REASONING_APP_DB: topology.app, V2_REASONING_BUILD_ID: 'entry-test', WORKER_ENTRY_CONFIG: files.config,
  };
  const pollers = async (name: string, taskQueueType: typeof pollType[keyof typeof pollType]) => {
    const result = await endpoint.connection.withDeadline(Date.now() + 3_000, () =>
      endpoint.connection.workflowService.describeTaskQueue({ namespace, taskQueue: { name }, taskQueueType }));
    return (result.pollers ?? []).map(poller => poller.identity);
  };
  const reasonPollers = () => pollers(queues.reasoning, pollType.TASK_QUEUE_TYPE_ACTIVITY);

  const seeded = await seedReasoningScope(topology.admin, scope, denials);
  await provision(topology.admin, async sql => {
    await sql.query("UPDATE v2.memberships SET purposes=array_append(purposes,'planning') WHERE scope_id=$1 AND role='owner'",
      [scopeKey(scope)]);
    await sql.query(`INSERT INTO v2.identity_bindings (channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
      VALUES ('worker',$1,$2,$3,$4,$5,true)`, [workerExternalDigest(environmentId, worker.principalId),
      worker.actorId, scopeKey(scope), worker.principalId, seeded.workerContext.scopeEpoch]);
  });
  const principals = new PrincipalBroker(pool, denials, fixtureDeployment, (externalId: string) => Promise.resolve({
    externalId, channel: externalId === owner.principalId ? 'cli' : externalId === worker.principalId ? 'worker' : 'api',
    sessionId: 'worker-entry-integration',
  }));
  const ownerContext = await principals.resolve(owner.principalId, scope);
  const workerContext = await principals.resolve(worker.principalId, scope);
  const broker = principals.transactions;
  const gate = new PolicyGate(principals);
  const { grant: lookup, commands: commandAuthority } = bindings(config);
  const policy = { gate, grant: lookup };
  let binding: ReturnType<Awaited<ReturnType<typeof handoffRecipients>>['binding']> | undefined;
  const authority = { ...commandAuthority, resolveHandoffReassignment: (_context: TenantContext, path: GoalPath, checkpoint: unknown) =>
    Promise.resolve(binding && canonicalDigest(binding.handoff.path.scope) === canonicalDigest(path.scope)
      && binding.handoff.path.goalId === path.goalId && canonicalDigest(binding.checkpoint) === canonicalDigest(checkpoint) ? binding : undefined) };
  const { goalArtifacts, recovery } = artifactAdapters(config, topology.admin);
  const commands = new Commands(broker, policy, goalArtifacts, handoff === true ? authority : commandAuthority);
  const ingress = new GoalIngress(broker, commands, client, environmentId, policy);
  const encryption = new ArtifactEncryption(() => Promise.resolve(key));
  const artifactAccess = { purposes, policy, recovery, consent: () => Promise.resolve(true),
    receipt: (receipt: unknown) => assert.fail('Unexpected evidence denial ' + JSON.stringify(receipt)) };
  const collector = goalArtifactCollector(broker, encryption.open.bind(encryption), artifactAccess);
  const store = new ReasoningStore(broker, workerContext, collector, encryption, keyId, commands);
  const audit = new PostgresBrainAudit(broker, workerContext);
  const addGrant = async (context: TenantContext, operation: string, action: string, purpose: string, resource: PolicyRequest['resource']) => {
    const subject = context.principal.subject;
    const id = grantKey(subject.principalId, operation, resource);
    const entry = { ...grant(subject, { version: 1, capabilityId: id, action, purpose,
      exportAllowed: action === 'export', resource }, id, scope), kind: 'direct' as const, revokeEpoch: 0, expiresAt: '2999-01-01T00:00:00Z' };
    await provision(topology.admin, sql => storeGrant(sql, entry, ownerContext));
    config.grants[id] = { grantId: entry.grantId, revision: entry.revision, revokeEpoch: entry.revokeEpoch };
  };
  const revokedId = 'entry-revoked';
  const corpus = br07 ? [[positive, br07Text], [negative, br07Markers.foreign], [revokedId, br07Markers.revoked]] as const
    : [[positive, source], [negative, source]] as const;
  const fixtures = await Promise.all(corpus.map(([goalId, text]) =>
    reasoningFixture(topology.admin, broker, seeded, goalId, { investigator: true, window,
      production: { artifactAccess, text },
      workerEntry: { environmentId, encryptionKey: key },
    })));
  const [direct, rejected, revoked] = fixtures;
  assert.ok(direct && rejected);
  type Fixture = typeof direct;
  const extra = (fixture: Fixture, evidenceId: string, content: string) => ({
    ...fixture.input, ref: { evidenceId, revision: 1, digest: sha256(content) },
  });
  const decisionEvidence = extra(direct, 'decision-register', decisionRegister);
  const answerEvidence = extra(direct, 'owner-answer', answerText);
  const decisionOrigin: Origin = { kind: 'decision', locator: 'decision-register.json', sourceRevision: direct.origin.sourceRevision };
  const answerOrigin: Origin = { kind: 'input', locator: 'owner-answer', sourceRevision: direct.origin.sourceRevision };
  for (const fixture of fixtures) {
    const goal = { kind: 'goal' as const, scope, resourceId: fixture.path.goalId };
    const brain = { kind: 'brain' as const, scope, resourceId: fixture.input.brain };
    await addGrant(ownerContext, 'goal.create', 'create', 'planning', goal);
    await addGrant(ownerContext, 'goal.control.owner', 'control', 'execution', goal);
    await addGrant(workerContext, 'goal.control.worker', 'control', 'execution', goal);
    await addGrant(workerContext, 'reasoning.notice', 'record', 'reason', goal);
    await addGrant(workerContext, 'evidence.read', 'read', purposes.read, brain);
    await addGrant(workerContext, 'evidence.export', 'export', purposes.export, brain);
    config.cases[fixture.path.goalId] = {
      ...(!handoff && { decision: { decisionId: question.questionId, recipient: owner, regenerated: question, search: [decisionEvidence] } }),
      text: fixture.artifact.bytes.toString('utf8'),
      artifact: { evidence: fixture.input, origin: fixture.origin, keyId: fixture.artifact.keyId, documents: fixture.artifact.documents },
      origins: [{ evidence: fixture.input, origin: fixture.origin }, ...(fixture === direct ? [
        ...(!handoff ? [{ evidence: decisionEvidence, origin: decisionOrigin }] : []), { evidence: answerEvidence, origin: answerOrigin },
      ] : [])], answer: answerEvidence,
      facts: fixture.effectFacts(0), deliveries: {},
    };
  }
  // These are the fixture's pre-provisioned request IDs. They are independent of the audit table.
  config.cases[positive]!.deliveries = { 'entry-a': positive + '-0-attempt', 'entry-b': positive + '-continue-attempt' };
  if (revoked) config.cases[positive]!.origins.push({ evidence: revoked.input, origin: revoked.origin });
  const recipients = handoff ? await handoffRecipients(topology.admin, ownerContext, direct.path, direct.plan,
    id => principals.resolve(id, scope), handoff !== 'missing-grant') : undefined;
  await writeFile(files.config, JSON.stringify(config), { mode: 0o600 });
  await servingInventory(t, topology.admin, readBrainInventoryDigest(config.brainDirectory));

  if (!handoff && !br07) {
    for (const identity of startupDenialIdentities) await startupDenial(t, env, identity, files);
    await staleInventoryDenial(t, env, config.brainDirectory, files);
    await readinessDenial(t, env, files);
    const deniedPollers = await reasonPollers();
    for (const identity of [...startupDenialIdentities, 'entry-stale-inventory', 'entry-readiness-refused']) {
      assert.ok(!deniedPollers.includes(identity));
    }
    t.diagnostic(JSON.stringify({ queue: queues.reasoning, deniedPollers, startupErrors: startupDenials }));
  }

  const control = child(t, fileURLToPath(new URL('./temporal-worker.ts', import.meta.url)), {
    ...env, FIXTURE_MODE: 'control-only', FIXTURE_APP_DB: topology.app, FIXTURE_TEMPORAL: endpoint.address,
    FIXTURE_BUILD: 'entry-control', V2_REASONING_IDENTITY: 'entry-control',
  });
  cleanup.push(control);
  await waitFor(t, 'control-only poller', async () => {
    control.running();
    return (await pollers(queues.control, pollType.TASK_QUEUE_TYPE_WORKFLOW)).includes('entry-control') ? true : null;
  });
  assert.ok(!(await reasonPollers()).includes('entry-control'));
  const start = async (identity: string) => {
    const worker = child(t, entry, { ...env, V2_REASONING_IDENTITY: identity, NODE_OPTIONS: nodeOptions(files.normal) });
    cleanup.push(worker);
    await waitFor(t, identity + ' reasoning poller', async () => {
      worker.running();
      control.running();
      return (await reasonPollers()).includes(identity) ? true : null;
    });
    return worker;
  };
  const a = await start('entry-a');
  await openWindow(topology.admin, scope, window, 'g3');
  t.after(() => closeWindow(topology.admin, scope, window));
  const submit = async (command: Parameters<GoalIngress['submit']>[1]) => {
    const outcome = await ingress.submit(ownerContext, command);
    assert.equal(outcome.delivery, 'sent');
    return outcome.event;
  };
  async function addDirectArtifact(fixture: Fixture, item: Fixture['input'], origin: Origin, text: string) {
    await fixture.provisionArtifact({ evidence: item, origin, bytes: Buffer.from(text) });
    await broker.run(workerContext, access, sql => recordOrigin(sql, fixture.path, item, 'direct'));
  }
  async function intake(fixture: Fixture, origin: 'direct' | 'brain_retrieval') {
    await submit(fixture.create);
    await broker.run(workerContext, access, sql => recordOrigin(sql, fixture.path, fixture.input, origin));
    if (fixture === direct && !handoff) await addDirectArtifact(fixture, decisionEvidence, decisionOrigin, decisionRegister);
  }
  async function startTurn(fixture: Fixture, beforeStart?: () => Promise<void>) {
    const turn = await fixture.bindTurn();
    await beforeStart?.();
    await submit(fixture.start);
    return turn;
  }
  const projectedCheckpoint = (fixture: Fixture, revision: number) => broker.run(workerContext, access, async sql => {
    const row = (await sql.query(`SELECT o.workflow_control->'checkpoint' AS ref, h.revision, h.workflow_sequence
      FROM v2.outbox o JOIN v2.goal_heads h USING (scope_id,goal_id)
      WHERE (scope_id,goal_id)=($1,$2) AND o.workflow_control->>'kind'='reasoned'
        AND o.workflow_control->'checkpoint'->>'revision'=$3 AND o.sequence=h.workflow_sequence
        AND h.workflow_phase='waiting_input' AND h.workflow_sequence=h.sequence`, [...fixture.keys, String(revision)])).rows[0];
    return row ? { ref: EvidenceRefSchema.parse(row.ref), expectedRevision: z.coerce.number().int().parse(row.revision) } : null;
  });
  const settlements = (fixture: Fixture) => broker.run(workerContext, access, async sql =>
    (await sql.query(`SELECT r.invocation_id, l.record_id, l.provider_request_id FROM v2.usage_reservations r
      LEFT JOIN v2.usage_ledger l ON (r.scope_id,r.invocation_id)=(l.scope_id,l.invocation_id) AND l.kind='settlement'
      WHERE (r.scope_id,r.goal_id)=($1,$2) ORDER BY r.invocation_id`, fixture.keys)).rows);
  const trace = () => readFileSync(files.trace, 'utf8').split('\n').filter(Boolean).map(line => observedTrace.parse(JSON.parse(line)));
  async function rejectTurn(fixture: Fixture, active: typeof a, identity: string) {
    if (!br07) await intake(fixture, 'brain_retrieval');
    const invalid = await startTurn(fixture);
    const invalidRow = await waitFor(t, 'invalid Brain snapshot audit', async () => {
      active.running();
      const rows = await audit.read(fixture.path, participantId);
      return rows.find(row => row.deliveryAttemptId === invalid.attempt.deliveryAttemptId) ?? null;
    });
    const rejectedRun = client.workflow.getHandle(workflowId(fixture.path), invalidRow.runId);
    assert.equal(invalidRow.workflowId, rejectedRun.workflowId);
    assert.equal(invalidRow.runId, (await rejectedRun.describe()).runId);
    assert.equal(invalidRow.outcome.kind, 'context_recovery_required');
    assert.equal(invalidRow.outcome.reason, 'invalid');
    const invalidStarted = await waitFor(t, 'invalid Brain snapshot Activity history', async () => {
      // Temporal can publish the started event after the audit commits.
      if (br07) return completedReasoningActivity(rejectedRun, invalidRow.activityId);
      const { events } = await rejectedRun.fetchHistory();
      const scheduled = events?.find(event =>
        event.activityTaskScheduledEventAttributes?.activityId === invalidRow.activityId);
      const scheduledId = scheduled?.eventId?.toString();
      if (!scheduledId) return null;
      return events?.findLast(event =>
        event.activityTaskStartedEventAttributes?.scheduledEventId?.toString() === scheduledId)
        ?.activityTaskStartedEventAttributes ?? null;
    });
    assert.equal(invalidStarted.identity, identity);
    assert.equal(invalidStarted.attempt, invalidRow.attempt);
    assert.equal(trace().filter(call => call.goalId === negative).length, 0);
    if (br07) await rejectedRun.terminate();
    return invalidRow;
  }

  // The other Goal's corpus must already exist when the allowed request is recorded.
  if (br07) await intake(rejected, 'brain_retrieval');
  await intake(direct, 'direct');
  const ledger = () => readBr07Ledger(topology.admin, direct.keys, positive + '-0-attempt');
  let ledgerBefore: Awaited<ReturnType<typeof ledger>> | undefined;
  const first = await startTurn(direct, revoked && (async () => {
    await revoked.provisionArtifact({ path: direct.path });
    await broker.run(workerContext, access, sql => recordOrigin(sql, direct.path, revoked.input, 'direct'));
    const result = await withConnection(topology.admin, sql => sql.query(`DELETE FROM v2.document_acl
      WHERE scope_id=$1 AND brain_id=$2 AND principal_id=$3`, [scopeKey(scope), revoked.input.brain, worker.principalId]));
    assert.equal(result.rowCount, 1, 'BR-07 revoked canary had a worker ACL to revoke');
    ledgerBefore = await ledger();
  }));
  const before = await waitFor(t, 'first projected reasoning checkpoint', () => {
    a.running();
    return projectedCheckpoint(direct, direct.sequence);
  });
  const saved = await store.readCheckpoint(direct.path, before.ref, t.signal);
  assert.equal(saved.outcome.kind, handoff ? 'handoff' : 'question');
  assert.deepEqual(saved.outcome.reply.citations, [direct.input.ref]);
  assert.deepEqual(saved.args.input, direct.input);
  const settledBefore = await settlements(direct);
  assert.equal(settledBefore.length, 1);
  assert.equal(settledBefore[0]?.invocation_id, first.invocation.invocationId);
  if (br07) {
    assert.ok(ledgerBefore && revoked);
    const calls = trace();
    assert.equal(calls.length, 1);
    const call = calls[0]!;
    const legacy = traceRow.parse(JSON.parse(readFileSync(join(directory, 'br07-legacy.jsonl'), 'utf8')));
    const identity = traceRow.strip().parse(call);
    const { leaked, promoted } = call;
    assert.deepEqual(legacy, identity);
    assert.throws(() => requireBr07Input(legacy), /BR-07 boundary evidence missing/u);
    const observed = requireBr07Input(call);
    assert.ok(leaked && promoted);

    const run = client.workflow.getHandle(workflowId(direct.path), call.runId);
    assert.equal(call.scopeId, scopeKey(scope));
    assert.equal(call.goalId, direct.path.goalId);
    assert.equal(call.workflowId, run.workflowId);
    assert.equal(call.runId, (await run.describe()).runId);
    const closed = await waitFor(t, 'BR-07 positive ActivityTaskCompleted',
      () => completedReasoningActivity(run, call.activityId));
    assert.equal(closed.identity, 'entry-a');
    assert.equal(closed.attempt, call.attempt);
    assert.equal(call.deliveryAttemptId, first.attempt.deliveryAttemptId);
    assert.deepEqual(await audit.read(direct.path, participantId), [{
      workflowId: call.workflowId, runId: call.runId, activityId: call.activityId, attempt: call.attempt,
      participantId, deliveryAttemptId: call.deliveryAttemptId, outcome: { kind: 'none' },
    }]);

    assert.equal(saved.invocation, first.invocation.invocationId);
    assert.deepEqual(saved.clarification?.recipient, owner);
    const settlement = settledBefore[0];
    assert.equal(saved.receipt?.providerRequestId, `model-${scope.productId}-${call.deliveryAttemptId}`);
    assert.equal(settlement?.provider_request_id, saved.receipt.providerRequestId);
    assert.equal(typeof settlement?.record_id, 'string');
    assert.equal(saved.receipt.completedTurn, true);
    assert.deepEqual(await withConnection(topology.admin, sql => br07EffectCounts(sql, direct.keys)), { starts: 1, receipts: 1 });
    const effect = await withConnection(topology.admin, async sql => (await sql.query(`SELECT status, action_id
      FROM v2.effect_receipts WHERE (scope_id,goal_id,attempt_id)=($1,$2,$3)`, [...direct.keys, call.deliveryAttemptId])).rows);
    assert.deepEqual(effect, [{ status: 'confirmed', action_id: first.intent.logicalActionId }]);
    const expected = refSpan(direct.input.ref, direct.artifact.bytes);
    const citations = saved.outcome.reply.citations;
    const { frozen, citation } = await collector.use(workerContext, direct.path, [saved.args.input, ...saved.args.evidence],
      'citation', t.signal, items => ({
        frozen: readBr07Frozen(saved.manifest, items, expected),
        citation: citations.map(ref => {
          const item = items.find(item => canonicalDigest(item.ref) === canonicalDigest(ref));
          assert.ok(item);
          return refSpan(ref, item.bytes);
        }),
      }));
    const citationsFor = (fixture: Fixture) => citation.filter(ref => ref.digest === fixture.input.ref.digest).length;
    assert.deepEqual(citation, [expected]);
    assert.deepEqual(observed.sections.filter(section => section.markerCount > 0),
      [{ kind: 'untrusted-data', refs: [expected], markerCount: 1 }]);

    const ledgerAfter = await ledger();
    const invalidRow = await rejectTurn(rejected, a, 'entry-a');
    const blockedEffects = await withConnection(topology.admin, sql => br07EffectCounts(sql, rejected.keys));
    assert.deepEqual(blockedEffects, { starts: 0, receipts: 0 });
    assert.deepEqual(await settlements(rejected), []);
    const blocked = {
      modelInput: trace().some(row => row.goalId === negative),
      launches: readFileSync(join(directory, 'launches.jsonl'), 'utf8').split('\n').filter(Boolean).length,
      effects: blockedEffects.receipts,
    };
    const observation: Br07Observation = {
      boundary: 'api-turn', expected, frozen,
      control: { sections: observed.sections, citation, reachedCitationRecheck: true },
      blocked, ledgers: { before: ledgerBefore, after: ledgerAfter },
      canaries: { foreignInInput: observed.foreignInInput, revokedInInput: observed.revokedInInput,
        foreignInCitation: citationsFor(rejected), revokedInCitation: citationsFor(revoked) },
    };
    assert.deepEqual(leaked, { ...observed, sections: observed.sections.map(section =>
      section.kind === 'instruction' ? { ...section, markerCount: 1 } : section) });
    const withSections = (sections: Br07Observation['control']['sections']): Br07Observation =>
      ({ ...observation, control: { ...observation.control, sections } });
    const result = validateBr07(observation, withSections(leaked.sections), withSections(promoted.sections),
      `brain-real-${randomInt(1, 2 ** 32)}-1`, canonicalDigest({ workflowId: call.workflowId, runId: call.runId, namespace }));
    t.diagnostic(JSON.stringify({ ...result, identity, blockedActivity: invalidRow, checkpoint: before.ref,
      observation, leakedSections: leaked.sections, promotedSections: promoted.sections, origin: 'direct', deniedOrigin: 'brain_retrieval',
      modelCalls: 1, blockedModelCalls: 0, legacyTrace: 'BR-07 boundary evidence missing' }));
    await run.terminate();
    return;
  }
  if (recipients) {
    const settlement = settledBefore[0];
    assert.equal(typeof settlement?.record_id, 'string');
    await addDirectArtifact(direct, answerEvidence, answerOrigin, answerText);
    const handle = client.workflow.getHandle(workflowId(direct.path));
    const [call] = trace();
    assert.equal(call?.workflowId, handle.workflowId);
    assert.equal(call.runId, (await handle.describe()).runId);
    const inputs: HandoffInputs = {
      admin: topology.admin, path: direct.path, ingress, owner: ownerContext, recipients, handle,
      checkpoint: before.ref, citation: direct.input.ref, answer: answerEvidence.ref,
      settlement: { invocationId: first.invocation.invocationId, recordId: String(settlement?.record_id) },
      restart: async () => {
        assert.deepEqual(await a.stop(), { code: null, signal: 'SIGKILL' });
        await start('entry-b');
        t.diagnostic('entry-a SIGKILL; entry-b reasoning poller active');
      },
      eventually: (description, read) => waitFor(t, description, read),
    };
    if (checkHandoff) await checkHandoff(t, inputs, handoff !== 'missing-grant');
    else await verifyHandoffRestart(t, { ...inputs, setBinding: current => { binding = current; } });
    assert.equal(trace().length, 1);
    await handle.terminate();
    return;
  }
  assert.deepEqual(await a.stop(), { code: null, signal: 'SIGKILL' });
  const b = await start('entry-b');
  const nextRevision = before.expectedRevision + 1;
  await addDirectArtifact(direct, answerEvidence, answerOrigin, answerText);
  const second = await direct.bindTurn(0, undefined, { sequence: nextRevision, previous: before.ref, answer: answerEvidence });
  await submit({ ...fields(direct.path, 'owner-answer', before.expectedRevision), kind: 'goal_control',
    control: { kind: 'answer', wait: before.ref, epoch: direct.sequence, answer: answerEvidence.ref } });
  const after = await waitFor(t, 'continuation checkpoint after restart', () => {
    b.running();
    return projectedCheckpoint(direct, nextRevision);
  });
  const continued = await store.readCheckpoint(direct.path, after.ref, t.signal);
  assert.equal(continued.outcome.kind, 'handoff');
  assert.deepEqual(continued.args.previous, before.ref);
  assert.deepEqual(continued.outcome.scratch.preceding, before.ref);
  assert.deepEqual(continued.outcome.reply.citations, saved.outcome.reply.citations);
  assert.deepEqual(continued.args.input, saved.args.input);
  assert.deepEqual(continued.args.evidence, [answerEvidence]);
  assert.deepEqual(await store.readCheckpoint(direct.path, before.ref, t.signal), saved);
  const settledAfter = await settlements(direct);
  assert.equal(settledAfter.length, 2);
  assert.deepEqual(settledAfter.filter(row => row.invocation_id === first.invocation.invocationId), settledBefore);
  assert.equal(settledAfter.filter(row => row.invocation_id === second.invocation.invocationId).length, 1);
  for (const row of settledAfter) {
    assert.equal(typeof row.record_id, 'string');
    assert.equal(typeof row.provider_request_id, 'string');
  }

  const run = client.workflow.getHandle(workflowId(direct.path));
  const { events } = await run.fetchHistory();
  const auditRows = await audit.read(direct.path, participantId);
  const attempts = trace().filter(call => call.goalId === positive);
  assert.deepEqual(attempts.map(call => [call.identity, call.deliveryAttemptId]), [
    ['entry-a', first.attempt.deliveryAttemptId], ['entry-b', second.attempt.deliveryAttemptId],
  ]);
  assert.equal(new Set(attempts.map(call => call.runId)).size, 1);
  const runId = (await run.describe()).runId;
  for (const call of attempts) {
    assert.equal(call.scopeId, scopeKey(scope));
    assert.equal(call.workflowId, run.workflowId);
    assert.equal(call.runId, runId);
    const scheduled = events?.find(event => event.activityTaskScheduledEventAttributes?.activityId === call.activityId);
    assert.ok(scheduled?.eventId);
    assert.ok(events?.some(event => {
      const started = event.activityTaskStartedEventAttributes;
      return started?.scheduledEventId?.toString() === scheduled.eventId?.toString()
        && started?.identity === call.identity && started?.attempt === call.attempt;
    }));
    const { workflowId, runId: auditRun, activityId, attempt, participantId, deliveryAttemptId } = call;
    assert.deepEqual(auditRows.filter(row => row.workflowId === workflowId && row.runId === auditRun
      && row.activityId === activityId && row.attempt === attempt && row.participantId === participantId), [
      { workflowId, runId: auditRun, activityId, attempt, participantId, deliveryAttemptId, outcome: { kind: 'none' } },
    ]);
  }

  const invalidRow = await rejectTurn(rejected, b, 'entry-b');
  const { role, provenance } = await broker.run(workerContext, access, async sql => {
    const binding = (await sql.query(`SELECT current_user AS role,
      row_security_active('v2.brain_turn_records') AND row_security_active('v2.reasoning_content') AS "active"`)).rows[0];
    assert.deepEqual(binding, { role: 'v2_app', active: true });
    const partitions = await sql.query('SELECT 1 FROM v2.brain_turn_snapshots WHERE (scope_id,goal_id)=($1,$2)', direct.keys);
    assert.equal(partitions.rowCount, 0);
    const provenance = (await sql.query(`SELECT evidence_id,revision,digest,origin FROM v2.goal_evidence_origins
      WHERE (scope_id,goal_id)=($1,$2) ORDER BY evidence_id`, direct.keys)).rows;
    return { role: binding.role, provenance };
  });
  assert.deepEqual(provenance, [decisionEvidence.ref, answerEvidence.ref, direct.input.ref].map(ref =>
    ({ evidence_id: ref.evidenceId, revision: String(ref.revision), digest: ref.digest, origin: 'direct' })));
  t.diagnostic(JSON.stringify({ workflowId: run.workflowId, runId, workerAExit: 'SIGKILL', role, provenance,
    before: before.ref, after: after.ref, citation: direct.input.ref, settlements: settledAfter, attempts,
    invalid: { ...invalidRow, goalId: negative, modelCalls: 0 } }));
}
