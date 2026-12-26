// #576 B1 F-05 4b reasoning worker (night/brainb1-4b-design-r2.md, binding fixture decisions). One independently
// killable process per execution, forked by brain-f05-temporal.ts with F05_WORKER_CONFIG. It composes what the
// production entry (src/entry/reasoning-worker.ts) composes, on its own role-scoped pools of the same compose
// PostgreSQL: PrincipalBroker service context on channel `worker`, the production GoalOrder, createProductionReasoning
// with the five Brain ports (createBrainExecutions, createBrainAuthority over PolicyGate, PostgresBrainSnapshots, the
// broker IPC client as credential provider, createCogneeBrainRoutes over the ingress IPC client) and the production
// worker options (goalWorkerOptions: reasoningActivities on the reasoning queue). Test-only inputs, never on the
// asserted Brain path: the launcher and OpenRouter transport refuse any call (the seeded requirement ends the turn at
// `context_material_unknown` before either), the legacy command authority, and a requirements port naming one unmet AC.
// Qualification wrappers only observe or park: the ingress transport, the route use observer, the artifact decryptor,
// an Activity interceptor and the Brain policy port (one optional park before the final reauthorization, released by
// the parent over IPC, then delegated unchanged). Every observation is appended to a file before the next statement.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Context } from '@temporalio/activity';
import { ApplicationFailure, CancelledFailure } from '@temporalio/common';
import { NativeConnection, Worker } from '@temporalio/worker';
import type { ActivityInboundCallsInterceptor } from '@temporalio/worker';
import { createCogneeBrainRoutes } from '../../src/brain/adapters/cognee.ts';
import type { BrainRoutes } from '../../src/brain/activity.ts';
import { createBrainAuthority } from '../../src/brain/authority.ts';
import { createBrainBrokerClient } from '../../src/brain/broker-ipc-client.ts';
import { createBrainExecutions, createWorkerCredentialIssuer, reasoningSegmentOrder } from '../../src/brain/executions.ts';
import type { CogneeIngressTransport } from '../../src/brain/ingress.ts';
import { createBrainIngressClient } from '../../src/brain/ingress-ipc-client.ts';
import { createBrainCredentialProvider } from '../../src/brain/issuance.ts';
import type { GoalArtifactAccess } from '../../src/context/artifacts.ts';
import { sameScope } from '../../src/contracts/scope.ts';
import type { ReasoningWorkerDeployment } from '../../src/entry/reasoning-worker-config.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { PostgresBrainSnapshots } from '../../src/persistence/brain-snapshots.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { postgresPool, scopeKey } from '../../src/persistence/postgres.ts';
import { openRouterTurn } from '../../src/reasoning/api-turn.ts';
import { createProductionReasoning } from '../../src/reasoning/root.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { goalWorkerOptions, runGoalWorkers } from '../../src/temporal/worker.ts';
import { gogo, hash } from '../contracts/fixtures.ts';
import { LegacyCommandsFixture } from '../fixtures/legacy-ingress.ts';
import { appendObservation, f05BuildId, F05WorkerConfigSchema, f05GrantKey } from './brain-f05-worker-wire.ts';
import type { F05WorkerCommand, F05WorkerConfig } from './brain-f05-worker-wire.ts';
import { launcherFixture } from './g2-regressions.ts';
import { fixtureDeployment, fixtureEffectsPolicy } from './pg-fixture.ts';

type ArtifactBinding = Parameters<ArtifactEncryption['open']>[2];
type Info = Readonly<{ workflowId: string; runId: string; activityId: string; attempt: number }>;

function failureOf(error: unknown) {
  if (error instanceof ApplicationFailure) return { type: error.type ?? null, nonRetryable: error.nonRetryable, cancelled: false };
  if (error instanceof CancelledFailure) return { type: null, nonRetryable: false, cancelled: true };
  return { type: error instanceof Error ? error.name : typeof error, nonRetryable: false, cancelled: false };
}

const errorKind = (error: unknown) => error instanceof Error
  ? (('kind' in error && typeof error.kind === 'string' ? error.kind : '') || error.name + ':' + error.message) : String(error);

export async function runF05Worker(config: F05WorkerConfig) {
  const environmentId = fixtureDeployment.environmentId;
  const goalByWorkflow = new Map(Object.keys(config.goals).map(goalId =>
    [opaqueWorkflowId(workflowKey(environmentId, { scope: gogo, goalId })), goalId]));
  const currentInfo = (): Info | undefined => {
    try {
      const { info } = Context.current();
      if (!info.workflowExecution) return undefined;
      return { workflowId: info.workflowExecution.workflowId, runId: info.workflowExecution.runId,
        activityId: info.activityId, attempt: info.attempt };
    } catch {
      return undefined;
    }
  };
  const observe = (ev: string, extra: Record<string, unknown> = {}, info = currentInfo()) => {
    const goalId = info && goalByWorkflow.get(info.workflowId);
    appendObservation(config.observations, { ev, identity: config.identity, at: Date.now(), ...(info ?? {}),
      ...(goalId ? { goalId } : {}), ...extra });
  };

  // The SDK's own cancellation signal of the Activity in flight: its abort is acknowledged from here, never inferred.
  const watched = new WeakSet<AbortSignal>();
  const watchSdk = () => {
    let signal: AbortSignal;
    try { signal = Context.current().cancellationSignal; } catch { return; }
    if (watched.has(signal)) return;
    watched.add(signal);
    const info = currentInfo();
    signal.addEventListener('abort', () => {
      const reason: unknown = signal.reason;
      observe('sdk-abort', { reason: reason instanceof Error ? `${reason.name}:${reason.message}` : String(reason) }, info);
    }, { once: true });
  };

  // Per Activity attempt: whether the Brain turn started (first policy call) and read the company artifact after it.
  type Turn = { brainStarted: boolean; afterRead: boolean; fired: boolean };
  const turns = new Map<string, Turn>();
  const turnState = () => {
    const info = currentInfo();
    if (!info) return undefined;
    const key = `${info.workflowId}/${info.runId}/${info.activityId}/${info.attempt}`;
    const existing = turns.get(key);
    if (existing) return existing;
    const created: Turn = { brainStarted: false, afterRead: false, fired: false };
    turns.set(key, created);
    return created;
  };
  const releases = new Map<string, () => void>();
  const released = new Set<string>();
  process.on('message', (message: F05WorkerCommand) => {
    if (message?.kind !== 'release') return;
    released.add(message.goalId);
    releases.get(message.goalId)?.();
  });
  const waitRelease = (goalId: string) => new Promise<void>(resolve => {
    if (released.has(goalId)) return resolve();
    releases.set(goalId, resolve);
  });

  const journal = new FileDenialJournal(config.journal.directory, config.journal.witness, Buffer.from(config.journal.key, 'hex'));
  // Role-scoped pools of this process (postgresPool caps a process at 16): the reasoning worker login (4, as the
  // production entry) and one provisioning connection for the effects policy and the artifact recovery port.
  const pool = postgresPool(config.appDb, 4);
  const admin = postgresPool(config.adminDb, 1);
  try {
    const verifyWorker: ReasoningWorkerDeployment['verifyWorker'] = credential => {
      assert.equal(credential, config.service.principalId);
      return Promise.resolve({ channel: 'worker', externalId: credential, sessionId: 'f05-reasoning-service' });
    };
    const service = new PrincipalBroker(pool, journal, fixtureDeployment, verifyWorker);
    const context = await service.resolve(config.service.principalId, gogo);
    if (context.channel !== 'worker' || context.principal.role !== 'service') throw new Error('reasoning_worker_identity_required');
    const broker = service.transactions;
    const credentials = createWorkerCredentialIssuer();
    const principals = new PrincipalBroker(pool, journal, fixtureDeployment, credentials.verify);
    const gate = new PolicyGate(principals);
    const grant: ReasoningWorkerDeployment['grant'] = (grantee, request) => {
      const resource = request.resource as unknown as { kind: string; resourceId: string; scope: Parameters<typeof scopeKey>[0] };
      const key = f05GrantKey(grantee.principal.subject.principalId, request.operation, resource, scopeKey(resource.scope));
      const ref = config.grants[key];
      if (!ref) observe('grant-miss', { principal: grantee.principal.subject.principalId, operation: request.operation,
        kind: resource.kind, resourceId: resource.resourceId });
      return Promise.resolve(ref);
    };
    const policy = { gate, grant };

    // Opens the Goal's artifacts and the company Brain artifact with their own keys; a company-key open during a Brain
    // turn is the gateway's citation read (observed only, the bytes are returned unchanged).
    const goalKey = Buffer.from(config.keys.goal, 'hex');
    const companyKey = Buffer.from(config.keys.company, 'hex');
    class ObservedEncryption extends ArtifactEncryption {
      override async open(keyId: string, sealed: Buffer, binding: ArtifactBinding): Promise<Buffer> {
        const bytes = await super.open(keyId, sealed, binding);
        const turn = keyId === 'company-key' ? turnState() : undefined;
        if (turn?.brainStarted) turn.afterRead = true;
        return bytes;
      }
    }
    const encryption = new ObservedEncryption(keyId => Promise.resolve(keyId === 'company-key' ? companyKey : goalKey));

    const resolvePlanDigests = () => Promise.resolve({ effectiveConfigDigest: hash, grantSnapshotDigest: hash, budgetPolicyDigest: hash });
    const commands = new LegacyCommandsFixture(broker, {
      resolvePlanDigests,
      resolveDecision: () => Promise.reject(new Error('f05_decision_unprovisioned')),
      resolveReplan: () => Promise.reject(new Error('f05_replan_unprovisioned')),
      goalArtifacts: { pool: admin, encryption, resolve: () => Promise.resolve([]) },
    });
    const order = new GoalOrder(broker, context, gogo, commands);

    const authority = createBrainAuthority({ ...policy, inventoryDigest: config.inventoryDigest });
    const brainPolicy: typeof authority = async (...args) => {
      watchSdk();
      const turn = turnState();
      const info = currentInfo();
      const goalId = info && goalByWorkflow.get(info.workflowId);
      if (turn && !turn.brainStarted) {
        turn.brainStarted = true;
      } else if (turn?.afterRead && !turn.fired && goalId && config.hold?.goalId === goalId) {
        // The first Brain policy call after the citation read is the gateway's final reauthorization.
        turn.fired = true;
        observe('hold-arrived');
        await waitRelease(goalId);
        observe('hold-released');
      }
      try {
        const result = await authority(...args);
        observe('policy', { allowed: result !== undefined && result !== null });
        return result;
      } catch (error) {
        observe('policy-error', { error: errorKind(error) });
        throw error;
      }
    };

    const ingress = createBrainIngressClient({ ca: Buffer.from(config.ingress.ca), caFingerprint: config.ingress.caFingerprint,
      cert: Buffer.from(config.ingress.cert), key: Buffer.from(config.ingress.key), path: config.ingress.path,
      ingressUri: config.ingress.ingressUri });
    const transport: CogneeIngressTransport = {
      openApi: (endpoint, signal) => ingress.openApi(endpoint, signal),
      async search(request, handle, bearer, signal) {
        watchSdk();
        observe('search', { deadline: request.deadline });
        try {
          const response = await ingress.search(request, handle, bearer, signal);
          observe('search-response', { status: response.status });
          return response;
        } catch (error) {
          observe('search-error', { error: errorKind(error), aborted: signal.aborted });
          throw error;
        }
      },
    };
    const cognee = createCogneeBrainRoutes({
      pins: [config.route.pin] as unknown as Parameters<typeof createCogneeBrainRoutes>[0]['pins'],
      imageDigest: config.route.imageDigest, audience: config.route.audience, ingress: transport,
    });
    const routes: BrainRoutes = async (...args) => (await cognee(...args)).map(route => ({
      ...route, observeUse: event => { observe('use', { outcome: event.outcome, candidates: event.candidates }); } }));
    const brainCredentials = createBrainCredentialProvider(createBrainBrokerClient({ ca: Buffer.from(config.broker.ca),
      caFingerprint: config.broker.caFingerprint, cert: Buffer.from(config.broker.cert), key: Buffer.from(config.broker.key),
      path: config.broker.path, brokerUri: config.broker.brokerUri }));

    const artifactAccess: GoalArtifactAccess = {
      purposes: { read: 'reason', export: 'verify' }, policy,
      recovery: { pool: admin, origin: () => Promise.resolve(undefined) },
      consent: (_context, path) => Promise.resolve(sameScope(path.scope, gogo) && Object.hasOwn(config.goals, path.goalId)),
      receipt: receipt => { observe('evidence-denial', { receipt }); },
    };

    await mkdir(join(config.home, 'snapshots'), { recursive: true });
    await mkdir(join(config.home, '.codex'), { recursive: true });
    await writeFile(join(config.home, '.codex/auth.json'), '{}', { mode: 0o600 });
    await mkdir(join(config.home, '.claude'), { recursive: true });
    await writeFile(join(config.home, '.claude/.credentials.json'), '{}', { mode: 0o600 });
    const { launcher } = launcherFixture(config.home, () => {
      observe('launch');
      return Promise.reject(new Error('f05: no launch expected before context_material_unknown'));
    });
    const slots = new ProviderSlots(join(config.home, 'slots.sqlite'));
    try {
      const apiTurn = openRouterTurn('f05-fixture-key', () => {
        observe('model-call');
        return Promise.reject(new Error('f05: no model call expected before context_material_unknown'));
      });
      const runtime = await createProductionReasoning({
        broker, context, encryption, keyId: config.keyId, commands, artifactAccess,
        brainPorts: { executions: createBrainExecutions({ principals, credentials,
          assignments: (path, lookup) => Promise.resolve(sameScope(path.scope, gogo) && lookup.kind === 'builder'
            && lookup.role === 'investigator' ? config.goals[path.goalId]?.reader : undefined),
          workerContext: scope => sameScope(context.principal.scope, scope) ? context : undefined,
          order: reasoningSegmentOrder(broker, context) }),
        policy: brainPolicy, snapshots: new PostgresBrainSnapshots(broker, context), credentials: brainCredentials, routes },
        brainOptions: { deadlineMs: config.deadlineMs },
        launcher, slots, root: join(config.home, 'snapshots'), window: config.window, apiTurn,
        resolveEffect: () => Promise.reject(new Error('f05: no effect expected before context_material_unknown')),
        effectPolicy: fixtureEffectsPolicy(admin, journal), resolvePlanDigests,
        requirements: () => Promise.resolve({ acceptance: [config.requirement], contracts: [] }),
        recipient: () => config.service, v1Permit: () => Promise.resolve(() => {}),
        notify: event => { observe('notice', { code: event.code }); return Promise.resolve(); },
      });
      const connection = await NativeConnection.connect({ address: config.address });
      try {
        const options = goalWorkerOptions({ connection, namespace: config.namespace, scope: gogo, buildId: f05BuildId, order,
          identity: config.identity, environmentId }, runtime);
        // Observation only: the Activity's start and its settled result or failure type, as the SDK reports them.
        const inbound: ActivityInboundCallsInterceptor = {
          async execute(input, next) {
            observe('activity-start');
            try {
              const result = await next(input);
              observe('activity-end', { result });
              return result;
            } catch (error) {
              observe('activity-end', { failure: failureOf(error) });
              throw error;
            }
          },
        };
        const worker = await Worker.create({ ...options, interceptors: { activity: [() => ({ inbound })] } });
        observe('ready', {}, undefined);
        await runGoalWorkers([worker]);
      } finally {
        await connection.close();
      }
    } finally {
      slots.close();
    }
  } finally {
    await Promise.allSettled([pool.end(), admin.end()]);
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.connected) process.once('disconnect', () => process.exit(1));
  const file = process.env.F05_WORKER_CONFIG;
  try {
    assert.ok(file, 'F05_WORKER_CONFIG');
    await runF05Worker(F05WorkerConfigSchema.parse(JSON.parse(readFileSync(file, 'utf8'))));
    process.exit(0);
  } catch (error) {
    process.stderr.write(`f05 worker: ${error instanceof Error ? error.stack ?? error.message : String(error)}\n`);
    process.exit(1);
  }
}
