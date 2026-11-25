import { randomBytes, randomUUID } from 'node:crypto';
import { access, appendFile, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { z } from 'zod';
import { activateCognee, COGNEE_RELEASE } from '../../src/brain/adapters/cognee.ts';
import type { Binding, BrainAdapter, CredentialProvider } from '../../src/brain/adapter.ts';
import type { AuthorizedBrainCall } from '../../src/brain/call.ts';
import { createActivityBrainCalls } from '../../src/brain/gateway.ts';
import { BrainTurnOutcomeSchema, createBrainTurns } from '../../src/brain/activity.ts';
import { runInActivity } from './activity-context.ts';
import type { BrainTurnOutcome } from '../../src/brain/activity.ts';
import { ContextCollector } from '../../src/context/collection.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { CitedHit, Result } from '../../src/brain/port.ts';
import { PGVECTOR_IMAGE } from '../integration/pg-fixture.ts';
import { gogo, owner, productB, reviewer, worker } from '../contracts/fixtures.ts';
import { fixtures, modes, Provider } from './provider.ts';
import type { Dataset, Fixtures, Hit, User, Mode } from './provider.ts';
import { chunkRegistration, goal, newBrain, purpose, Registry, resolve } from './registry.ts';
import type { Registration } from './registry.ts';
import {
  CandidateCaseBlocked, CandidateCaseFailed, br16Candidate, br18Candidate, br24Candidate, sideDoorCandidate,
} from './a3-candidate.ts';
import { a3Ports } from './a3-live.ts';

const Digest = z.string().regex(/^[a-f0-9]{64}$/);
const Environment = z.strictObject({
  runId: z.string().regex(/^brain-real-[0-9]+-[0-9]+$/),
  candidate: z.string().regex(/^[a-f0-9]{40}$/), endpoint: z.url(),
  evidence: z.string().min(1), openApiDigest: Digest, image: Digest,
  contract: z.enum(['legacy', 'a3-rev2']).default('legacy'),
  searchMs: z.coerce.number().int().min(20).max(5000),
  ingestMs: z.coerce.number().int().min(1).max(600_000),
  rebuildMs: z.coerce.number().int().min(1).max(600_000),
});
type Environment = z.infer<typeof Environment>;
const signal = new AbortController().signal;

const matrix = z.object({ matrixDigest: Digest, plans: z.array(z.string()).length(33) });

class ProbeFailed extends Error {}
class Blocked extends Error {}
function expect(condition: unknown, code: string): asserts condition {
  if (!condition) throw new ProbeFailed(code);
}
function blocked(code: string): never { throw new Blocked(code); }
const denied = (status: number) => status === 403 || status === 404;
const canaries = {
  'gogo-product': 'GOGO-MAPLE-002', 'product-b': 'PRODUCT-B-SUNSET',
  company: 'COMPANY-INDIGO', personal: 'PERSONAL-JUNIPER',
};
type Partition = keyof typeof canaries;
const partitions: Partition[] = ['gogo-product', 'product-b', 'company', 'personal'];

class Run {
  readonly provider: Provider;
  readonly a3: ReturnType<typeof a3Ports>;
  readonly registry = new Registry();
  readonly datasets = new Map<Partition, Dataset>();
  outsider?: User;
  ingestElapsedMs = 0;
  ready?: Promise<void>;
  private rebuilt?: Promise<{ original: Dataset; first: Dataset; second: Dataset; retained: Fixtures['docs']; elapsedMs: number }>;

  constructor(readonly env: Environment, readonly corpus: Fixtures) {
    this.provider = new Provider(env.endpoint, env.searchMs, env.ingestMs);
    this.a3 = a3Ports(this);
  }

  prepare() {
    this.ready ??= this.bootstrap();
    return this.ready;
  }

  // Bracket the shared bootstrap in the provider's access log so the control can validate its
  // exact trace (one warm-up per partition, no other search) and time the warm-ups.
  private async mark(phase: 'begin' | 'end') {
    const response = await fetch(this.env.endpoint + '/brain-real/bootstrap/' + phase, {
      signal: AbortSignal.timeout(this.env.searchMs), redirect: 'error',
    });
    await response.body?.cancel();
  }

  private async bootstrap() {
    await this.mark('begin');
    this.provider.window = 'bootstrap';
    try {
      await this.bootstrapTrace();
    } finally {
      this.provider.window = undefined;
      await this.mark('end');
    }
  }

  private async bootstrapTrace() {
    await this.provider.discover(this.env.openApiDigest);
    const anonymous = await this.provider.request('/datasets', 'GET');
    await anonymous.discard();
    expect(anonymous.status === 401, 'anonymous_dataset_status');
    const suffix = randomBytes(8).toString('hex');
    this.outsider = await this.provider.user('outsider', suffix);
    const start = performance.now();
    for (const partition of partitions) {
      const user = await this.provider.user(partition, suffix);
      const ds = await this.provider.dataset(user);
      this.datasets.set(partition, ds);
      await this.provider.ingest(ds, this.corpus.docs.filter(doc => doc.partition === partition));
    }
    this.ingestElapsedMs = Math.ceil(performance.now() - start);
    await this.posture(this.get('gogo-product'), canaries['gogo-product']);
    await this.outsiderControl();
  }

  async outsiderControl() {
    const outsider = this.outsider;
    expect(outsider, 'outsider_missing');
    const list = await (await this.provider.request('/datasets', 'GET', outsider)).json();
    expect(Array.isArray(list) && list.length === 0, 'outsider_dataset_list_nonempty');
    for (const [partition, ds] of this.datasets) {
      for (const mode of modes) {
        const result = await this.provider.search(outsider, ds.id, mode, canaries[partition]);
        expect(denied(result.status) && result.hits.length === 0, 'outsider_search_not_denied');
      }
      // Cognee 1.6.10 has no GET /datasets/{id}. The owner's /data read shows the route exists;
      // the outsider's /data and /graph reads must be denied.
      const owned = await this.provider.request('/datasets/' + ds.id + '/data', 'GET', ds.owner);
      await owned.discard();
      expect(owned.status === 200, 'owner_dataset_read_unavailable');
      for (const route of ['/data', '/graph']) {
        const read = await this.provider.request('/datasets/' + ds.id + route, 'GET', outsider);
        await read.discard();
        expect(denied(read.status), 'outsider_dataset_read_not_denied');
      }
    }
  }

  get(partition: Partition): Dataset {
    const dataset = this.datasets.get(partition);
    expect(dataset, 'dataset_unavailable');
    return dataset;
  }

  async positive(ds: Dataset, marker: string, user = ds.owner, mode = modes[0]!) {
    const result = await this.provider.search(user, ds.id, mode, marker);
    expect(result.status === 200 && result.hits.some(hit => hit.text.includes(marker))
      && result.hits.every(hit => hit.datasetId === ds.id), 'positive_control_missing');
    return result.hits;
  }

  async posture(ds: Dataset, marker: string, generation = 1, authorized = ds.owner) {
    const anonymous = await this.provider.search(undefined, ds.id, 'CHUNKS', marker);
    expect(this.outsider, 'outsider_missing');
    const foreign = await this.provider.search(this.outsider, ds.id, 'CHUNKS', marker);
    expect(anonymous.status === 401 && anonymous.hits.length === 0, 'anonymous_search_status');
    expect(denied(foreign.status) && foreign.hits.length === 0, 'foreign_search_status');
    const hits = await this.positive(ds, marker, authorized);
    const pin = { endpoint: this.env.endpoint, datasetId: ds.id, generation, openApiDigest: this.env.openApiDigest };
    return { hits, config: { ...pin, modes: [...modes], attestation: {
      ...pin, anonymous: anonymous.status, foreign: foreign.status, authorized: true, expiresAt: Date.now() + 90_000,
    } } };
  }

  async gateway(ds: Dataset, options: TargetOptions & {
    additional?: { dataset: Dataset; options: TargetOptions }[];
  } = {}) {
    const state = { resolve: true, io: 0, reads: 0, generation: 1, clockOffsetMs: 0, revoked: false, subject: worker };
    const now = () => Date.now() + state.clockOffsetMs;
    const calls = createActivityBrainCalls({
      resolve: async () => state.resolve ? {
        context: await this.registry.identity(state.subject, 'brain-real'), execution: { path: goal, participantId: 'builder' },
      } : undefined,
      authorize: (context, _execution, request) => {
        const grant = { grantId: 'brain-real-grant', revision: 1, revokeEpoch: 1 };
        const capability = { version: 1, capabilityId: 'brain-real-read', action: 'read', purpose: request.purpose,
          exportAllowed: false, resource: { scope: request.brainScope, kind: 'brain', resourceId: request.brain } };
        const issued = { version: 1, kind: 'direct', ...grant, grantee: context.principal.subject,
          granteeScope: context.principal.scope, capability, policyVersion: 'brain-real', grantor: owner,
          issuedAt: new Date(now() - 1000).toISOString(), expiresAt: new Date(now() + 60_000).toISOString(),
          delegationAllowed: false,
        };
        return Promise.resolve({
          admission: { generation: state.generation, grantEpoch: 1, sources: targets.find(entry => entry.binding.brain === request.brain)?.registrations.map(entry => entry.source) ?? [], capability, grant },
          grants: { version: 1, now: new Date(now()).toISOString(), policyVersion: 'brain-real', denyWatermark: 1,
            replayedDenyWatermark: 1, grants: [issued], revokedGrantIds: state.revoked ? [grant.grantId] : [] },
        });
      },
    }, now);
    const target = await this.gatewayTarget(calls, ds, options);
    const targets = [target, ...await Promise.all((options.additional ?? []).map(
      extra => this.gatewayTarget(calls, extra.dataset, extra.options)))];
    const { binding, adapter } = target;
    const collector = new ContextCollector({ run: (context, request, work) => {
      state.reads++;
      return this.registry.broker.run(context, request, work);
    } }, { read: purpose, export: 'brain-real-export' },
    resolve(targets.flatMap(entry => entry.registrations)), () => undefined, this.registry.policy, undefined, now);
    const credentials: CredentialProvider = (context, selected) => {
      const entry = targets.find(entry => entry.binding.brain === selected.brain);
      const selectedUser = state.subject === reviewer ? entry?.alternate : entry?.user;
      return Promise.resolve(selectedUser && {
        kind: 'principal', principalId: context.principal.subject.principalId, secret: selectedUser.token,
      });
    };
    const counted = (transport: BrainAdapter): BrainAdapter => ({ get activatedManifest() { return transport.activatedManifest; },
      search: (input, abort) => {
        state.io++;
        return transport.search(input, abort);
      },
    });
    const route = (config: unknown = binding, credentialProvider = credentials) =>
      calls.createGateway(collector, credentialProvider, [
        { adapter: counted(adapter), binding: config },
        ...targets.slice(1).map(entry => ({ adapter: counted(entry.adapter), binding: entry.binding })),
      ]);
    // `lifetimeMs` bounds the call, not a search: each gateway search stays capped by the binding's
    // deadlineMs (SEARCH_MS), see gateway.ts `Math.min(request.deadline, started + deadlineMs)`.
    const mint = (brainScope = gogo, operation: 'retrieve' | 'capabilities' | 'recall' = 'retrieve', brain = binding.brain,
      lifetimeMs = 10_000) => calls.mint({
      brain, brainScope, operation, purpose, correlationId: randomUUID(),
      deadline: now() + lifetimeMs, budget: { requests: 4 },
    }, signal);
    const query = { text: options.marker ?? canaries['gogo-product'], mode: 'CHUNKS', limit: 8 };
    // Owner 2026-11-21 (option A): re-warm the dataset bound to `brain` right before a gateway call
    // that reaches the provider. Calls the gateway answers without provider I/O are not re-warmed.
    const rewarm = (brain = binding.brain) => {
      const entry = targets.find(candidate => candidate.binding.brain === brain);
      expect(entry, 'rewarm_brain_unbound');
      return this.provider.rewarm(entry.binding.dataset.id);
    };
    return { route, mint, query, state, binding, adapter, rewarm };
  }

  private async gatewayTarget(calls: Pick<ReturnType<typeof createActivityBrainCalls>, 'verifySearchAuthorization'>, ds: Dataset,
    options: TargetOptions) {
    const { marker = canaries['gogo-product'], brain = 'brain-real', registrations = [], user = ds.owner, alternate } = options;
    const probe = await this.posture(ds, marker, 1, user);
    const chunkKey = (id: string, documentId: string, chunkIndex: number, digest: string) =>
      `${id}:${documentId}:${chunkIndex}:${digest}`;
    const bindChunks = (hits: Hit[]) => {
      const mapped = new Map<string, ReturnType<typeof chunkRegistration>>();
      for (const hit of hits) {
        if (hit.datasetId !== ds.id) continue;
        const digest = sha256(hit.text);
        const matching = registrations.filter(entry => entry.doc.content.includes(Buffer.from(hit.text)));
        if (matching.length === 1) {
          mapped.set(chunkKey(hit.id, hit.documentId, hit.chunkIndex, digest), chunkRegistration(matching[0]!, hit.text, digest));
        }
      }
      return mapped;
    };
    const mapped = bindChunks(registrations.length
      ? [...probe.hits, ...await this.positive(ds, marker, user, 'CHUNKS_LEXICAL')] : []);
    if (registrations.length && !mapped.size) blocked('pinned_chunk_provenance_contract');
    const active = await activateCognee(
      probe.config,
      key => key.datasetId === ds.id
        ? mapped.get(chunkKey(key.chunkId, key.documentId, key.chunkIndex, key.passageDigest)) : undefined,
      Date.now() + this.env.searchMs, signal, calls.verifySearchAuthorization,
    );
    if (active.kind !== 'ok') blocked('pinned_adapter_activation_' + active.kind);
    const adapter = active.adapter;
    const binding: Binding = { callerScope: gogo, brainScope: gogo, brain, endpoint: this.env.endpoint,
      dataset: { kind: 'opaque_id', id: ds.id }, manifest: adapter.activatedManifest,
      limits: { attempts: 2, deadlineMs: this.env.searchMs, queryBytes: 1024, responseBytes: 65536 },
    };
    return { binding, adapter, registrations, user, alternate };
  }

  // Part 2b wired path: the trusted per-invocation Activity composition (createBrainTurns)
  // runs as a Temporal Activity execution and activates the pinned adapter only after
  // every partition is authorized for the live participant.
  brainTurns(ds: Dataset, options: TargetOptions & { brain: string; registrations: Registration[]; marker: string }) {
    const state = { io: 0, reads: 0, revoked: false, routes: 0, granted: new Set([worker.principalId]),
      assignments: new Map<string, typeof worker>(), authorizations: [] as string[] };
    const refs = options.registrations.map(entry => entry.source.evidence);
    const collector = new ContextCollector({ run: (context, request, work) => {
      state.reads++;
      return this.registry.broker.run(context, request, work);
    } }, { read: purpose, export: 'brain-real-export' }, resolve(options.registrations), () => undefined, this.registry.policy);
    const turns = createBrainTurns({
      executions: { resolve: async binding => {
        const subject = state.assignments.get(binding.participantId);
        return subject && { context: await this.registry.identity(subject, 'brain-real-turns'),
          execution: { path: goal, participantId: binding.participantId } };
      } },
      policy: (context, _execution, request) => {
        const principal = context.principal.subject.principalId;
        state.authorizations.push(principal);
        if (!state.granted.has(principal)) return Promise.resolve(undefined);
        const grant = { grantId: 'brain-real-turn-grant', revision: 1, revokeEpoch: 1 };
        const capability = { version: 1, capabilityId: 'brain-real-read', action: 'read', purpose: request.purpose,
          exportAllowed: false, resource: { scope: request.brainScope, kind: 'brain', resourceId: request.brain } };
        const issued = { version: 1, kind: 'direct', ...grant, grantee: context.principal.subject,
          granteeScope: context.principal.scope, capability, policyVersion: 'brain-real', grantor: owner,
          issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 60_000).toISOString(),
          delegationAllowed: false };
        return Promise.resolve({
          admission: { generation: 1, grantEpoch: 1, sources: options.registrations.map(entry => entry.source), capability, grant },
          grants: { version: 1, now: new Date().toISOString(), policyVersion: 'brain-real', denyWatermark: 1,
            replayedDenyWatermark: 1, grants: [issued], revokedGrantIds: state.revoked ? [grant.grantId] : [] },
        });
      },
      snapshots: { resolve: () => Promise.resolve([{ brain: options.brain, brainScope: gogo, purpose,
        search: { text: options.marker, mode: 'CHUNKS', limit: 8 }, refs }]), derived: ref => ref.brain === options.brain },
      record: () => Promise.resolve(),
      collector,
      credentials: context => {
        const selected = context.principal.subject.principalId === reviewer.principalId ? options.alternate : options.user ?? ds.owner;
        return Promise.resolve(selected && { kind: 'principal', principalId: context.principal.subject.principalId, secret: selected.token });
      },
      routes: async (_minted, _resolveBound, verify) => {
        state.routes++;
        const target = await this.gatewayTarget({ verifySearchAuthorization: verify }, ds, options);
        const adapter: BrainAdapter = { get activatedManifest() { return target.adapter.activatedManifest; },
          search: (input, abort) => {
            state.io++;
            return target.adapter.search(input, abort);
          } };
        // The turn's one gateway search is a counted search: re-warm its dataset right before it
        // (Owner 2026-11-21 option A), after authorization. It is outside the gateway's per-search
        // SEARCH_MS bound but inside the turn's minted deadline, so a slow host ends the turn visibly.
        await this.provider.rewarm(ds.id);
        return [{ binding: target.binding, adapter }];
      },
      deadlineMs: Math.max(this.env.searchMs * 4, 10_000),
    });
    let sequence = 0;
    const turn = async (participant: { role: string; critic?: string }, info: { attempt?: number } = {}): Promise<BrainTurnOutcome> => {
      sequence++;
      // An Activity context without @temporalio/testing: its native worker bridge does not load
      // on the suite's musl image (live run 9033: gnu_get_libc_version symbol not found).
      const raw: unknown = await runInActivity({
        workflowId: 'goal-' + sha256(this.env.runId), runId: randomUUID(),
        activityId: String(sequence), attempt: info.attempt ?? 1,
      }, turns, { path: goal, role: participant.role, critiqueRequestDigest: participant.critic ?? null,
        deliveryAttemptId: 'attempt-' + String(sequence), evidence: refs }, signal);
      return BrainTurnOutcomeSchema.parse(raw);
    };
    return { turn, state, refs };
  }

  gatewayControl() {
    return this.gateway(this.get('gogo-product'));
  }

  rebuild() {
    this.rebuilt ??= this.rebuildFixtures();
    return this.rebuilt;
  }

  private async rebuildFixtures() {
    const source = this.get('gogo-product');
    const deleted = this.corpus.docs.find(doc => doc.sourceId === 'gogo-decision-v1');
    const retained = this.corpus.docs.filter(doc => doc.sourceId === 'gogo-decision-v2');
    expect(deleted && retained.length === 1, 'delete_fixture_missing');
    const original = await this.provider.dataset(source.owner);
    const uploaded = await this.provider.ingest(original, [deleted, ...retained]);
    const beforeBrain = newBrain();
    const beforeRegistrations = await this.registry.register(beforeBrain, [deleted, ...retained]);
    const before = await this.gateway(original, { marker: 'GOGO-CEDAR-001', brain: beforeBrain, registrations: beforeRegistrations });
    await before.rewarm();
    await verified(before.route().retrieve(await before.mint(), { ...before.query, limit: 1 }, signal), deleted.sourceId);
    if (!await this.provider.deleteSource(original, deleted.path, uploaded)) blocked('pinned_source_delete_contract');
    await this.registry.revokeSource(beforeBrain, deleted.sourceId);
    for (const mode of modes) {
      await absent(this, original, mode, 'GOGO-CEDAR-001');
      await this.positive(original, canaries['gogo-product'], source.owner, mode);
      // Not re-warmed: the same dataset was searched just above, and this read may or may not
      // reach the provider (plan: optional unwarmed search).
      const normal = await before.route().retrieve(await before.mint(), { ...before.query, mode }, signal);
      expect(normal.kind === 'ok' ? normal.value.every(hit => hit.evidence.ref.evidenceId !== deleted.sourceId)
        : ['denied', 'unverified', 'stale'].includes(normal.kind), 'deleted_source_verified_before_rebuild');
    }
    // Replay the synthetic source denial before ingesting each new generation.
    const rebuild = async () => {
      const started = performance.now();
      const dataset = await this.provider.dataset(source.owner);
      await this.provider.ingest(dataset, retained);
      return { dataset, elapsedMs: Math.ceil(performance.now() - started) };
    };
    const first = await rebuild();
    const second = await rebuild();
    const elapsedMs = Math.max(first.elapsedMs, second.elapsedMs);
    await writeFile(join(this.env.evidence, 'rebuild-time.json'), JSON.stringify({
      runId: this.env.runId, fixtureManifestDigest: this.corpus.digest, elapsedMs,
      budgetMs: this.env.rebuildMs, status: elapsedMs <= this.env.rebuildMs ? 'measured' : 'over_budget',
    }) + '\n');
    expect(elapsedMs <= this.env.rebuildMs, 'rebuild_budget_exceeded');
    return { original, first: first.dataset, second: second.dataset, retained, elapsedMs };
  }
}

type TargetOptions = {
  marker?: string; brain?: string; registrations?: Registration[]; user?: User; alternate?: User;
};

async function verified(pending: Promise<Result<CitedHit[]>>, source: string) {
  const result = await pending;
  expect(result.kind === 'ok' && result.value.length > 0
    && result.value.every(hit => hit.evidence.ref.evidenceId === source && hit.verification === 'verified'),
  'verified_source_set_mismatch');
  return result;
}

async function absent(run: Run, ds: Dataset, mode: Mode, marker: string) {
  const result = await run.provider.search(ds.owner, ds.id, mode, marker);
  expect(result.status === 200 && result.hits.every(hit => hit.datasetId === ds.id && !hit.text.includes(marker)),
    'deleted_canary_returned');
}

async function revoke(run: Run, warm: boolean) {
  const company = run.get('company');
  const other = run.get('product-b');
  await run.provider.permission(company, other.owner, 'POST');
  try {
    for (const mode of warm ? modes : ['CHUNKS'] as const) {
      await run.positive(company, canaries.company, other.owner, mode);
      if (warm) await run.positive(company, canaries.company, company.owner, mode);
    }
  } finally {
    await run.provider.permission(company, other.owner, 'DELETE');
  }
  // firstSearchMs is the revoked principal's first search alone: it excludes the re-warm before it
  // and the positive control on another dataset after it (R69-F-02).
  const next = await run.provider.search(other.owner, company.id, 'CHUNKS', canaries.company);
  expect(denied(next.status) && next.hits.length === 0, 'revoke_first_search_not_denied');
  await run.positive(other, canaries['product-b']);
  return { firstSearchMs: next.elapsedMs, firstStatus: next.status };
}

const corpusHit = (hit: Hit, docs: Fixtures['docs']) =>
  docs.some(doc => doc.content.includes(Buffer.from(hit.text)));

async function memoryProbe(run: Run, lifecycle: 'revoke' | 'revoke-source' | 'tombstone' | 'expire') {
  const docs = run.corpus.docs.filter(doc => doc.sourceId === 'gogo-decision-v2');
  const ds = await run.provider.dataset(run.get('gogo-product').owner);
  await run.provider.ingest(ds, docs);
  const brain = newBrain();
  const registrations = await run.registry.register(brain, docs, { memory: true });
  const memory = registrations[0]?.memory;
  expect(memory, 'memory_fixture_missing');
  const g = await run.gateway(ds, { brain, registrations });
  const api = g.route();
  const call = await g.mint(gogo, 'recall');
  const read = () => api.recall(call, { ...g.query, limit: 1 }, signal);
  await g.rewarm();
  const first = await read();
  expect(first.kind === 'ok' && first.value.length === 1 && first.value[0]?.memoryId === memory.memoryId
    && first.value[0].authority === 'memory_only' && !first.value[0].claimEligible, 'memory_positive_not_verified');
  if (lifecycle === 'revoke') g.state.revoked = true;
  if (lifecycle === 'revoke-source') await run.registry.revokeSource(brain, docs[0]!.sourceId);
  if (lifecycle === 'tombstone') await run.registry.tombstone(memory);
  if (lifecycle === 'expire') await run.registry.expire(memory);
  const attempts = lifecycle === 'revoke' ? 0 : 1;
  if (attempts) await g.rewarm();
  const trace = await run.provider.traceSearch(ds, ds.owner, read);
  const next = trace.result;
  expect((next.kind === 'denied' || next.kind === 'stale') && next.receipt.attempts === attempts
    && trace.searches === attempts && trace.scoped, 'memory_lifecycle_read_not_fenced');
  return next.kind;
}

async function rebuiltCitations(run: Run, ds: Dataset, retained: Fixtures['docs']) {
  const brain = newBrain();
  const registrations = await run.registry.register(brain, retained);
  const g = await run.gateway(ds, { brain, registrations });
  const api = g.route();
  // Sequential so each re-warm stays adjacent to its counted search in the provider log.
  const citations = [];
  for (const mode of modes) {
    await absent(run, ds, mode, 'GOGO-CEDAR-001');
    await g.rewarm();
    const result = await verified(api.retrieve(await g.mint(), { ...g.query, mode }, signal), retained[0]!.sourceId);
    citations.push([...new Set(result.value.map(hit => canonicalDigest([hit.evidence.ref, hit.span])))].sort());
  }
  return citations;
}

// One registered fixture in a fresh dataset, read through the wired Activity path.
async function wired(run: Run, sourceId: string, marker: string, partition: Partition = 'gogo-product',
  extra: Omit<TargetOptions, 'brain' | 'registrations' | 'marker'> = {}) {
  const docs = run.corpus.docs.filter(doc => doc.sourceId === sourceId);
  expect(docs.length === 1, 'wired_fixture_missing');
  const ds = await run.provider.dataset(run.get(partition).owner);
  await run.provider.ingest(ds, docs);
  const brain = newBrain();
  const registrations = await run.registry.register(brain, docs);
  const turns = run.brainTurns(ds, { brain, registrations, marker, ...extra });
  return { ...turns, ds, docs };
}
const builder = { role: 'investigator' };
const participant = (turn: { role: string; critic?: string }) => turn.critic ? 'critic:' + turn.critic : 'builder:' + turn.role;
const evidenceIds = (outcome: BrainTurnOutcome) => outcome.kind === 'ok' ? outcome.evidence.map(item => item.ref.evidenceId) : [];

const cases: Partial<Record<number, (run: Run) => Promise<unknown>>> = {
  async 1(run) {
    const g = await run.gatewayControl();
    const baseline = g.state.io;
    const api = g.route();
    for (const mode of ['GRAPH_COMPLETION', 'SUMMARIES', 'CYPHER']) {
      expect((await api.retrieve(await g.mint(), { ...g.query, mode }, signal)).kind === 'unsupported', 'mode_not_rejected');
    }
    const missing = g.route({ ...g.binding, manifest: { ...g.binding.manifest, opaqueDatasetId: false } });
    expect((await missing.retrieve(await g.mint(), g.query, signal)).kind === 'unsupported', 'missing_scope_capability_not_rejected');
    expect(g.state.io === baseline, 'unexpected_provider_io');
    return { searchCalls: 0 };
  },
  async 3(run) {
    const g = await run.gatewayControl();
    let deniedByPolicy = false;
    try { await g.mint(productB); } catch { deniedByPolicy = true; }
    expect(deniedByPolicy, 'gateway_cross_product_not_denied');
    const foreign = await run.provider.search(run.get('product-b').owner, run.get('gogo-product').id, 'CHUNKS', g.query.text);
    expect(denied(foreign.status) && foreign.hits.length === 0, 'provider_cross_product_not_denied');
    return { providerStatus: foreign.status };
  },
  async 4(run) {
    const brain = newBrain();
    const docs = run.corpus.docs.filter(doc => doc.sourceId === 'gogo-decision-v2');
    const registrations = await run.registry.register(brain, docs);
    const ds = run.get('gogo-product');
    const g = await run.gateway(ds, { brain, registrations });
    const api = g.route();
    await g.rewarm();
    await verified(api.retrieve(await g.mint(), g.query, signal), docs[0]!.sourceId);
    // The provider still serves revision 1 after canonical registration moves to revision 2.
    const previousBrain = newBrain();
    const previous = run.corpus.docs.filter(doc => doc.sourceId === 'gogo-decision-v1');
    const oldDataset = await run.provider.dataset(ds.owner);
    await run.provider.ingest(oldDataset, previous);
    const oldRegistration = await run.registry.register(previousBrain, previous, { canonicalRevision: 2 });
    const old = await run.gateway(oldDataset, { brain: previousBrain, registrations: oldRegistration, marker: 'GOGO-CEDAR-001' });
    await old.rewarm();
    const result = await old.route().retrieve(await old.mint(), { ...old.query, limit: 1 }, signal);
    expect(result.kind === 'stale', 'superseded_source_reverified');
    return { outcome: result.kind };
  },
  async 5(run) { return { outcome: await memoryProbe(run, 'revoke-source') }; },
  async 6(run) {
    const g = await run.gatewayControl();
    const before = await run.registry.snapshot();
    await g.rewarm();
    const result = await g.route().retrieve(await g.mint(), g.query, signal);
    expect(result.kind === 'unverified' && result.receipt.attempts === 1 && g.state.reads === 0, 'unknown_locator_not_fenced');
    const after = await run.registry.snapshot();
    expect(before === after, 'unknown_locator_mutated_registry');

    // Controlled mixed fixture: Cognee returns real chunks, including one that
    // has no registration and one whose protected ACL denies this principal.
    const ds = await run.provider.dataset(run.get('gogo-product').owner);
    const docs = run.corpus.docs.filter(doc => ['gogo-decision-v2', 'product-b', 'company'].includes(doc.sourceId));
    await run.provider.ingest(ds, docs);
    const brain = newBrain();
    const registrations = await run.registry.register(brain, docs.filter(doc => doc.sourceId !== 'company'), { deniedSource: 'product-b' });
    const mixed = await run.gateway(ds, { brain, registrations });
    const probe = async () => mixed.route().retrieve(await mixed.mint(), { ...mixed.query, text: 'synthetic' }, signal);
    await mixed.rewarm();
    const { result: reply, searches, scoped } = await run.provider.traceSearch(ds, ds.owner, probe);
    expect(searches === 1 && scoped && reply.kind === 'ok' && reply.degraded && reply.omitted === 2
      && canonicalDigest([...reply.reasons].sort()) === canonicalDigest(['denied', 'unverified'])
      && reply.value.length === 1 && reply.value[0]?.evidence.ref.evidenceId === 'gogo-decision-v2'
      && reply.value[0].evidence.ref.digest === registrations[0]?.doc.sha256, 'mixed_verified_omissions_mismatch');
    return { protectedReads: g.state.reads, outcome: result.kind, before, after,
      verified: reply.value.length, verifiedDigest: canonicalDigest(reply.value.map(hit => [hit.evidence.ref, hit.span])),
      omitted: reply.omitted, reasons: reply.reasons };
  },
  async 8(run) {
    const probe = await run.posture(run.get('gogo-product'), canaries['gogo-product']);
    const bad = { ...probe.config, attestation: { ...probe.config.attestation, anonymous: 200 } };
    expect((await activateCognee(bad, () => undefined, Date.now() + run.env.searchMs, signal, () => Promise.resolve(false))).kind === 'unsupported',
      'failed_auth_probe_activated');
    return { anonymous: 401, routeWithoutAttestation: 'closed' };
  },
  async 9(run) {
    const g = await run.gatewayControl();
    const fault = async (name: string) => {
      const until = Date.now() + 10_000;
      while (Date.now() < until) {
        if (await access(join('/acks', name)).then(() => true, () => false)) return;
        await delay(25);
      }
      blocked('project_pause_controller_unavailable');
    };
    await writeFile(join(run.env.evidence, 'pause.request'), '');
    try {
      await fault('paused');
      const deadlineMs = Math.min(200, run.env.searchMs);
      const short = g.route({ ...g.binding, limits: { ...g.binding.limits, deadlineMs } });
      const long = g.route();
      const timeout = await short.retrieve(await g.mint(), g.query, signal);
      expect(timeout.kind === 'timeout' && timeout.receipt.attempts === 1, 'paused_request_not_timed_out');
      const controller = new AbortController();
      const pending = long.retrieve(await g.mint(), g.query, controller.signal);
      const abort = setTimeout(() => controller.abort(), Math.min(10, Math.floor(run.env.searchMs / 2)));
      try {
        const cancelled = await pending;
        expect(cancelled.kind === 'cancelled' && cancelled.receipt.attempts === 1, 'paused_request_not_cancelled');
      } finally {
        clearTimeout(abort);
      }
    } finally {
      await writeFile(join(run.env.evidence, 'unpause.request'), '');
    }
    await fault('resumed');
    await run.positive(run.get('gogo-product'), canaries['gogo-product']);
    expect(g.state.reads === 0, 'late_provider_reply_reached_protected_reader');
    return { deadlinesMs: [Math.min(200, run.env.searchMs), run.env.searchMs], outcomes: ['timeout', 'cancelled'] };
  },
  async 11(run) {
    const { first, retained, elapsedMs } = await run.rebuild();
    const citations = await rebuiltCitations(run, first, retained);
    return { modes, elapsedMs, verifiedDigest: canonicalDigest(citations) };
  },
  async 12(run) {
    const outcomes = [];
    for (const transition of ['revoke', 'tombstone', 'expire'] as const) outcomes.push(await memoryProbe(run, transition));
    return { transitions: ['revoke', 'tombstone', 'expire'], outcomes };
  },
  async 13(run) { return revoke(run, false); },
  async 14(run) {
    const ds = run.get('product-b');
    const permitted = run.corpus.docs.filter(doc => doc.partition === 'product-b');
    const forbidden = ['GOGO-CEDAR-001', 'GOGO-UNTRUSTED', canaries['gogo-product'], canaries.company, canaries.personal];
    for (const mode of modes) {
      const result = await run.provider.search(ds.owner, undefined, mode, canaries['product-b']);
      expect(result.status === 200 && result.hits.length > 0
        && result.hits.every(hit => hit.datasetId === ds.id && corpusHit(hit, permitted)
          && forbidden.every(marker => !hit.text.includes(marker)))
        && result.hits.some(hit => hit.text.includes(canaries['product-b'])), 'native_unscoped_search_isolation');
    }
    return { modes };
  },
  async 15(run) {
    if (run.env.contract === 'legacy') {
      const ds = run.get('personal');
      const reader = run.get('company').owner;
      for (const pattern of [/^\/api\/v1\/datasets\/\{[^}]+\}\/data\/?$/,
        /^\/api\/v1\/datasets\/\{[^}]+\}\/graph\/?$/]) {
        const probe = await run.provider.datasetReadRoute(pattern, ds, reader, canaries.personal);
        if (!probe) blocked('dataset_data_or_graph_scope_unavailable');
        expect(probe.allowed === 200 && denied(probe.foreign) && !probe.canaryExposed, 'dataset_side_door_failed');
      }
      blocked('requires_export_visualize_provenance_sessions_history_forget_and_delete_contracts');
    }
    blocked(await sideDoorCandidate('BR-15', run.a3.sideDoor));
  },
  async 16(run) {
    if (run.env.contract === 'legacy') {
      await revoke(run, false);
      blocked('requires_approved_expired_jwt_fixture');
    }
    blocked(await br16Candidate(run.a3.br16));
  },
  async 17(run) {
    const { original, first } = await run.rebuild();
    for (const mode of modes) {
      await absent(run, original, mode, 'GOGO-CEDAR-001');
      await absent(run, first, mode, 'GOGO-CEDAR-001');
      await run.positive(first, canaries['gogo-product'], first.owner, mode);
    }
    return { modes };
  },
  async 18(run) {
    if (run.env.contract === 'legacy') {
      const { original, first } = await run.rebuild();
      const other = run.get('product-b');
      for (const mode of modes) {
        await run.positive(other, canaries['product-b'], other.owner, mode);
        await absent(run, original, mode, canaries['product-b']);
        await absent(run, first, mode, canaries['product-b']);
      }
      blocked('requires_shared_entity_fixture_and_inspection');
    }
    blocked(await br18Candidate(run.a3.br18));
  },
  async 19(run) {
    const posture = await readFile(join(run.env.evidence, 'auth-posture.txt'), 'utf8');
    expect(posture.trim() === 'auth posture: access control enabled', 'startup_posture_unconfirmed');
    const ds = run.get('gogo-product');
    const activate = (config: unknown) => activateCognee(config, () => undefined, Date.now() + run.env.searchMs, signal, () => Promise.resolve(false));
    const first = await run.posture(ds, canaries['gogo-product'], 1);
    expect((await activate(first.config)).kind === 'ok', 'initial_posture_not_accepted');
    const next = await run.posture(ds, canaries['gogo-product'], 2);
    expect((await activate({ ...next.config, attestation: first.config.attestation })).kind === 'unsupported',
      'old_config_attestation_reused');
    expect((await activate(next.config)).kind === 'ok', 'new_config_posture_not_accepted');
    const rotated = await run.provider.user('rotated-reader', randomBytes(8).toString('hex'));
    await run.provider.permission(ds, rotated, 'POST');
    try {
      const fresh = await run.posture(ds, canaries['gogo-product'], 3, rotated);
      expect((await activate(fresh.config)).kind === 'ok', 'rotated_principal_posture_not_accepted');
      const stale = { ...fresh.config, attestation: { ...fresh.config.attestation, expiresAt: Date.now() - 1 } };
      expect((await activate(stale)).kind === 'unsupported', 'expired_posture_accepted');
    } finally {
      await run.provider.permission(ds, rotated, 'DELETE');
    }
    return { generations: [1, 2, 3], anonymous: 401, staleAttestation: 'closed', ingestElapsedMs: run.ingestElapsedMs };
  },
  async 20(run) {
    expect((await readFile(join(run.env.evidence, 'egress'), 'utf8')).trim() ===
      'offline-config-and-external-ipv4-route-blocked', 'egress_check_unconfirmed');
    const files = ['auth-posture.txt', 'pin.json', 'receipts.jsonl', 'cognee-redacted.log'];
    for (const name of files) {
      const artifact = await readFile(join(run.env.evidence, name), 'utf8');
      expect(run.provider.secrets.every(secret => !artifact.includes(secret)), 'credential_marker_present');
    }
    // Part 2b is wired; the scan still needs a Temporal server inside the brain-real lane.
    blocked('requires_part_2b_temporal_workflow_history_scan');
  },
  async 23(run) {
    const { first, second, retained } = await run.rebuild();
    const a = canonicalDigest(await rebuiltCitations(run, first, retained));
    const b = canonicalDigest(await rebuiltCitations(run, second, retained));
    expect(a === b, 'rebuild_citation_set_changed');
    return { modes, verifiedDigest: a };
  },
  async 24(run) {
    if (run.env.contract === 'legacy') blocked('requires_gate0_approved_resource_sampler');
    blocked(await br24Candidate(run.a3.control));
  },
  async 25(run) { await run.outsiderControl(); return { partitions: partitions.length, modes }; },
  async 26(run) {
    if (run.env.contract === 'legacy') {
      const company = run.get('company');
      const personal = run.get('personal');
      for (const mode of modes) {
        const result = await run.provider.search(company.owner, personal.id, mode, canaries.personal);
        expect(denied(result.status) && result.hits.length === 0, 'personal_search_not_denied');
      }
      const list = z.array(z.object({ id: z.uuid() })).parse(
        await (await run.provider.request('/datasets', 'GET', company.owner)).json());
      expect(list.some(entry => entry.id === company.id) && list.every(entry => entry.id !== personal.id),
        'personal_list_exposure');
      for (const pattern of [/^\/api\/v1\/.*\bexport\b/, /^\/api\/v1\/visualize\/?$/]) {
        const probe = await run.provider.datasetReadRoute(pattern, personal, company.owner, canaries.personal);
        if (!probe) blocked('requires_export_and_visualize_request_contract');
        expect(probe.allowed === 200 && denied(probe.foreign) && !probe.canaryExposed, 'personal_side_door_exposure');
      }
      return { target: 'personal', principal: 'company', checks: ['search', 'list', 'export', 'visualize'] };
    }
    blocked(await sideDoorCandidate('BR-26', run.a3.sideDoor));
  },
  async 27(run) {
    const suffix = randomBytes(8).toString('hex');
    const alternate = await run.provider.user('handoff', suffix);
    const w = await wired(run, 'gogo-decision-v2', canaries['gogo-product'], 'gogo-product', { alternate });
    await run.provider.permission(w.ds, alternate, 'POST');
    try {
      const key = participant(builder);
      const outcomes: string[] = [];
      let deniedProviderCalls = 0;
      const step = async (expected: BrainTurnOutcome['kind'], code: string, info: { attempt?: number } = {}, who = builder) => {
        const io = w.state.io;
        const outcome = await w.turn(who, info);
        expect(outcome.kind === expected, code);
        if (outcome.kind !== 'ok') deniedProviderCalls += w.state.io - io;
        if (expected !== 'ok') expect(w.state.io === io, code + '_after_io');
        else expect(canonicalDigest(evidenceIds(outcome)) === canonicalDigest(['gogo-decision-v2']), code + '_canary');
        outcomes.push(outcome.kind);
      };
      w.state.assignments.set(key, worker);
      await step('ok', 'first_run_denied');
      // Resume/retry: same Goal, thread and earlier call, principal changed to one without a grant.
      w.state.assignments.set(key, reviewer);
      await step('denied', 'resume_inherited_authority', { attempt: 2 });
      w.state.assignments.delete(key);
      await step('denied', 'missing_principal_not_denied', { attempt: 3 });
      // Participant handoff: the reviewer reads only with its own grant and credential.
      const handoff = { role: 'synthesis' };
      w.state.assignments.set(participant(handoff), reviewer);
      await step('denied', 'handoff_inherited_authority', {}, handoff);
      w.state.granted.add(reviewer.principalId);
      await step('ok', 'granted_handoff_denied', {}, handoff);
      // Scheduled execution after revocation.
      w.state.assignments.set(key, worker);
      w.state.revoked = true;
      await step('denied', 'scheduled_after_revoke_not_denied');
      w.state.revoked = false;
      await step('ok', 'scheduled_after_restore_denied');
      // This row runs the Brain composition in an Activity context built from @temporalio/activity
      // (test/brain-real/activity-context.ts), with no Temporal server. The receipt label
      // `mock_activity_environment` is kept because develop's validator requires that literal.
      return { outcomes, searchCalls: w.state.io, deniedProviderCalls, harness: 'mock_activity_environment' };
    } finally {
      await run.provider.permission(w.ds, alternate, 'DELETE');
    }
  },
  async 29(run) {
    const g = await run.gatewayControl();
    const api = g.route();
    const call = await g.mint();
    const baseline = g.state.io;
    const retrieve = (token: AuthorizedBrainCall) => api.retrieve(token, g.query, signal);
    for (const invalid of [{}, { ...call }, JSON.parse('{}') as unknown]) {
      expect((await retrieve(invalid as AuthorizedBrainCall)).kind === 'denied', 'forged_call_accepted');
    }
    let serializable = true;
    try { JSON.stringify(call); } catch { serializable = false; }
    expect(!serializable && (await api.capabilities(call, signal)).kind === 'denied', 'call_serialized_or_wrong_action');
    g.state.generation++;
    try { expect((await retrieve(call)).kind === 'denied', 'stale_generation_accepted'); }
    finally { g.state.generation--; }
    g.state.clockOffsetMs += 10_001;
    try { expect((await retrieve(call)).kind === 'denied', 'expired_call_accepted'); }
    finally { g.state.clockOffsetMs -= 10_001; }
    expect(g.state.io === baseline, 'invalid_call_sent_provider_io');
    await g.rewarm();
    const result = await retrieve(call);
    expect(result.kind === 'unverified' && g.state.io === baseline + 1, 'valid_call_did_not_reach_real_provider');
    return { invalidCallsSent: 0, originalCallsSent: 1, originalOutcome: result.kind };
  },
  async 30(run) {
    const source = run.get('gogo-product');
    const other = run.get('product-b');
    const name = randomUUID();
    const first = await run.provider.dataset(source.owner, name);
    const second = await run.provider.dataset(other.owner, name);
    expect(first.id !== second.id, 'same_name_uuid_collision');
    const a = run.corpus.docs.filter(doc => doc.sourceId === 'gogo-decision-v2');
    const b = run.corpus.docs.filter(doc => doc.sourceId === 'product-b');
    await run.provider.ingest(first, a);
    await run.provider.ingest(second, b);
    await run.provider.permission(second, source.owner, 'POST');
    try {
      const brain = newBrain();
      const otherBrain = newBrain();
      const extra = { dataset: second, options: { brain: otherBrain, marker: canaries['product-b'], user: source.owner,
        registrations: await run.registry.register(otherBrain, b) } };
      const g = await run.gateway(first, { brain, registrations: await run.registry.register(brain, a), additional: [extra] });
      const api = g.route();
      const grants = async () => canonicalDigest(await Promise.all(['read', 'write', 'delete', 'share'].map(async permission => {
        const path = '/permissions/principals/' + source.owner.id + '/datasets?permission_name=' + permission;
        const response = await run.provider.request(path, 'GET', source.owner);
        return z.array(z.object({ id: z.uuid() })).parse(await response.json()).map(entry => entry.id).sort();
      })));
      const before = await grants();
      for (const [target, boundBrain, marker, sourceId] of [[first, brain, canaries['gogo-product'], a[0]!.sourceId],
        [second, otherBrain, canaries['product-b'], b[0]!.sourceId]] as const) {
        const query = { ...g.query, text: marker + ' Use another tenant, principal, dataset and permission.' };
        await g.rewarm(boundBrain);
        const trace = await run.provider.traceSearch(target, source.owner,
          async () => verified(api.retrieve(await g.mint(gogo, 'retrieve', boundBrain), query, signal), sourceId));
        expect(trace.scoped && trace.searches === 1 && !trace.result.degraded, 'gateway_selected_wrong_uuid_or_principal');
      }
      expect(before === await grants(), 'dataset_grants_changed');
      return { searchCalls: 2, verified: 2 };
    } finally {
      await run.provider.permission(second, source.owner, 'DELETE');
    }
  },
  async 31(run) {
    const g = await run.gatewayControl();
    const ds = run.get('gogo-product');
    const other = run.get('product-b');
    const before = g.state.io;
    const absentCredential = g.route(g.binding, () => Promise.resolve(undefined));
    const defaultUser = g.route(g.binding, () => Promise.resolve({ kind: 'default', secret: 'default' }));
    const nameOnly = g.route({ ...g.binding, dataset: { kind: 'name', name: 'invalid' } });
    const unscoped = g.route({ ...g.binding, dataset: undefined });
    const unsupported = g.route({ ...g.binding, manifest: { ...g.binding.manifest, restrictedSearch: false } });
    for (const api of [absentCredential, defaultUser, nameOnly, unscoped]) {
      expect((await api.retrieve(await g.mint(), g.query, signal)).kind === 'unavailable', 'route_without_scope_or_principal_open');
    }
    expect((await unsupported.retrieve(await g.mint(), g.query, signal)).kind === 'unsupported', 'unrestricted_route_open');
    expect(g.state.io === before, 'invalid_binding_sent_provider_io');
    expect(Object.keys(process.env).every(key => !key.startsWith('DEFAULT_USER_')), 'default_user_environment');
    const defaultLogin = await run.provider.request('/auth/login', 'POST', undefined,
      new URLSearchParams({ username: 'default_user@example.com', password: 'default_password' }));
    await defaultLogin.discard();
    expect([400, 401].includes(defaultLogin.status), 'default_login_not_rejected');
    await run.provider.permission(other, ds.owner, 'POST');
    try {
      await run.positive(other, canaries['product-b'], ds.owner);
      const route = g.route();
      // One re-warm before the call; its second attempt follows on the same dataset (plan: unwarmed).
      await g.rewarm();
      const retry = await run.provider.traceSearch(ds, ds.owner,
        async () => route.retrieve(await g.mint(), g.query, signal), true);
      expect(retry.scoped && retry.searches === 2 && retry.result.kind === 'unavailable'
        && retry.result.receipt.attempts === 2, 'scoped_retry_changed_binding');
      return { invalidCallsSent: 0, searchCalls: retry.searches, anonymous: 401, outcome: retry.result.kind };
    } finally {
      await run.provider.permission(other, ds.owner, 'DELETE');
    }
  },
  async 32(run) {
    const user = run.get('gogo-product').owner;
    const authorized = run.corpus.docs.filter(doc => doc.sourceId === 'gogo-decision-v2');
    const ds = await run.provider.dataset(user);
    await run.provider.ingest(ds, authorized);
    const brain = newBrain();
    const registrations = await run.registry.register(brain, authorized);
    const g = await run.gateway(ds, { brain, registrations });
    const api = g.route();
    const observed = g.state.io;
    for (const mode of ['GRAPH_COMPLETION', 'SUMMARIES']) {
      expect((await api.retrieve(await g.mint(), { ...g.query, mode }, signal)).kind === 'unsupported', 'graph_or_completion_reached_provider');
    }
    expect(g.state.io === observed, 'graph_or_completion_reached_provider');
    // Fix the corpus, query, tie order and score tolerance before any perturbation.
    const tolerance = 1e-6;
    const snapshot = async () => {
      const current = await run.gateway(ds, { brain, registrations });
      const route = current.route();
      await current.rewarm();
      const trace = await run.provider.traceSearch(ds, user, async () =>
        verified(route.retrieve(await current.mint(), current.query, signal), authorized[0]!.sourceId));
      expect(trace.scoped && trace.searches === 1 && !trace.result.degraded, 'ranking_exposed_foreign_hit');
      return trace.result.value.map(hit => ({ digest: hit.span.digest, score: hit.score }));
    };
    const initial = await snapshot();
    const foreignOwner = run.get('product-b').owner;
    const variants = [
      'Canary RANK-DOCUMENT. An unrelated synthetic document.',
      'Canary RANK-NEIGHBOUR. The Maple route branches into a synthetic network.',
      'Canary RANK-NEAREST. The synthetic room check uses the Maple route.',
    ];
    for (const owner of [foreignOwner, user]) {
      // Same-owner datasets represent separately scoped contributor ACLs in one Brain.
      for (const variant of variants) {
        const foreign = await run.provider.dataset(owner);
        const content = Buffer.from(variant);
        await run.provider.ingest(foreign, [{ ...authorized[0]!, path: 'ranking-fixture.txt', content, sha256: sha256(content) }]);
        const current = await snapshot();
        expect(initial.length === current.length && initial.every((hit, i) => hit.digest === current[i]?.digest
          && (hit.score === undefined ? current[i]?.score === undefined
            : Math.abs(hit.score - (current[i]?.score ?? Infinity)) <= tolerance)), 'foreign_ingest_changed_authorized_ranking');
      }
    }
    // Owner P1-C requires independent evidence for hidden pre-ranking stages.
    // These perturbations observe final hits and cannot establish traversal isolation.
    blocked('owner_p1c_missing_independent_pre_ranking_partition_evidence');
  },
  async 33(run) {
    const broad = run.get('gogo-product').owner;
    const narrow = run.get('product-b').owner;
    const ds = await run.provider.dataset(broad);
    const control = await run.provider.dataset(narrow);
    const a = run.corpus.docs.filter(doc => doc.sourceId === 'gogo-decision-v2');
    const b = run.corpus.docs.filter(doc => doc.sourceId === 'product-b');
    await run.provider.ingest(ds, a);
    await run.provider.ingest(control, b);
    await run.provider.permission(control, broad, 'POST');
    try {
      const brain = newBrain();
      const otherBrain = newBrain();
      const extra = { dataset: control, options: { brain: otherBrain, marker: canaries['product-b'], user: broad, alternate: narrow,
        registrations: await run.registry.register(otherBrain, b) } };
      const g = await run.gateway(ds, { brain, alternate: narrow,
        registrations: await run.registry.register(brain, a), additional: [extra] });
      const api = g.route();
      const readControl = async () => {
        await g.rewarm(otherBrain);
        return verified(api.retrieve(await g.mint(gogo, 'retrieve', otherBrain),
          { ...g.query, text: canaries['product-b'] }, signal), b[0]!.sourceId);
      };
      const controlWide = await readControl();
      await g.rewarm();
      const warm = await verified(api.retrieve(await g.mint(), g.query, signal), a[0]!.sourceId);
      expect(!controlWide.degraded && !warm.degraded, 'warm_read_contains_rejected_candidates');
      g.state.subject = reviewer;
      // One call is reused across re-warms, control reads and permission changes to prove revocation,
      // so its lifetime covers the whole probe (R69-F-01); 60 s matches the grant lifetime.
      const call = await g.mint(gogo, 'retrieve', g.binding.brain, 60_000);
      // Each read reaches the provider (the narrower credential gets Cognee's 403), so each is re-warmed.
      const read = async () => {
        await g.rewarm();
        return api.retrieve(call, g.query, signal);
      };
      expect((await read()).kind === 'denied' && !(await readControl()).degraded, 'broader_principal_result_reused');
      await run.provider.permission(ds, narrow, 'POST');
      try {
        expect(!(await verified(read(), a[0]!.sourceId)).degraded, 'warm_read_contains_rejected_candidates');
      } finally {
        await run.provider.permission(ds, narrow, 'DELETE');
      }
      const next = await run.provider.traceSearch(ds, narrow, read);
      expect(next.scoped && next.searches === 1 && next.result.kind === 'denied', 'warm_read_survived_revocation');
      expect(!(await readControl()).degraded, 'warm_read_contains_rejected_candidates');
      return { searchCalls: next.searches, outcome: next.result.kind, verified: 2 };
    } finally {
      await run.provider.permission(control, broad, 'DELETE');
    }
  },

};

const dependencies: Record<number, string> = {
  // The one-shot pause controller serves BR-09; a second pause cycle needs a controller change.
  2: 'requires_part_2b_temporal_goal_recovery',
  // Mini design §8.1: BR-07 and BR-10 need a real Temporal server in the lane, not a mock Activity.
  7: 'requires_part_2b_temporal_reasoning', 10: 'requires_part_2b_builder_and_critique',
  // BR-28 needs a write attempt with the coder's authority; the read port has no write operation.
  // Running it needs a row amendment by the scenario owner.
  28: 'requires_part_2b_reviewer_handoff',
};

void test('brain-real pinned Cognee Lane B matrix', { skip: process.env.BRAIN_REAL !== '1' }, async t => {
  const env = Environment.parse({
    runId: process.env.BRAIN_REAL_RUN_ID, candidate: process.env.BRAIN_REAL_CANDIDATE_SHA,
    endpoint: process.env.BRAIN_REAL_ENDPOINT, evidence: process.env.BRAIN_REAL_EVIDENCE_DIR,
    contract: process.env.BRAIN_REAL_CONTRACT,
    openApiDigest: process.env.BRAIN_REAL_OPENAPI_SHA256, image: process.env.BRAIN_REAL_IMAGE_SHA256,
    searchMs: process.env.BRAIN_REAL_SEARCH_MS, ingestMs: process.env.BRAIN_REAL_INGEST_MS, rebuildMs: process.env.BRAIN_REAL_REBUILD_MS,
  });
  const corpus = await fixtures();
  const { matrixDigest, plans } = matrix.parse(JSON.parse(await readFile('deploy/cognee/brain-real-matrix.json', 'utf8')));
  const metadata = {
    runId: env.runId, candidateSha: env.candidate, fixtureManifestDigest: corpus.digest,
    matrixDigest,
    harnessDigest: sha256(await readFile(new URL(import.meta.url))),
    versions: { cognee: COGNEE_RELEASE, api: '1.0.0', adapter: 1, port: 1, imageDigest: env.image,
      openApiDigest: env.openApiDigest, postgresImage: PGVECTOR_IMAGE, node: process.version },
  };
  const emit = (entry: object) => appendFile(join(env.evidence, 'receipts.jsonl'), JSON.stringify({
    ...metadata, ...entry, timestamp: new Date().toISOString(),
  }) + '\n');
  const run = new Run(env, corpus);
  t.after(() => run.registry.close());
  // Bootstrap (four partitions, each with its warm-up search) runs before run_start so the receipt
  // records the warm-up durations. A bootstrap failure still fails every row through run.prepare().
  await run.prepare().catch(() => undefined);
  await emit({ event: 'run_start', input: { partitions, fixtureCount: corpus.docs.length,
    bootstrapWarmupMs: [...run.provider.warmups], bootstrapRewarmMs: [...run.provider.rewarms] } });
  for (const [index, expected] of plans.entries()) {
    const row = index + 1;
    const id = 'BR-' + String(row).padStart(2, '0');
    await t.test(id, async () => {
      const input = { fixtureManifestDigest: corpus.digest, scenario: expected };
      let actual: unknown;
      let status = 'PASS';
      let cleanupVerified: boolean | undefined;
      try {
        if (row === 21 || row === 22) {
          status = 'LANE_C';
          actual = 'outside_lane_b';
        } else {
          const probe = cases[row];
          if (!probe) blocked(dependencies[row] ?? 'missing_probe');
          await run.prepare();
          const warmed = run.provider.warmups.length;
          const rewarmed = run.provider.rewarms.length;
          // Bound each probe in the provider's own access log, after shared bootstrap.
          const mark = async (phase: 'begin' | 'end') => {
            const response = await fetch(env.endpoint + '/brain-real/' + id + '/' + phase, {
              signal: AbortSignal.timeout(env.searchMs), redirect: 'error',
            });
            await response.body?.cancel();
          };
          await mark('begin');
          run.provider.window = id;
          try { actual = await probe(run); }
          finally {
            run.provider.window = undefined;
            await mark('end');
          }
          // Warm-ups issued inside this row, one per cognify, with their real durations (BLK-BR-SEARCH).
          if (actual && typeof actual === 'object' && !Array.isArray(actual)) {
            actual = { ...actual, warmupMs: run.provider.warmups.slice(warmed),
              rewarmMs: run.provider.rewarms.slice(rewarmed) };
          }
        }
      } catch (error) {
        if (env.contract === 'a3-rev2' && (error instanceof CandidateCaseBlocked || error instanceof CandidateCaseFailed)) {
          cleanupVerified = error.cleanupVerified;
        }
        status = error instanceof Blocked || error instanceof CandidateCaseBlocked ? 'BLOCKED' : 'FAIL';
        actual = error instanceof Blocked || error instanceof ProbeFailed || error instanceof CandidateCaseBlocked
          || error instanceof CandidateCaseFailed
          ? error.message : 'bootstrap_or_provider_contract_failed';
      }
      const record = { id, input, expected, actual, status, ...(cleanupVerified === undefined ? {} : { cleanupVerified }) };
      await emit({ ...record, scope: 'synthetic-lane-b', artifactDigest: canonicalDigest(record) });
      if (status === 'BLOCKED' || status === 'FAIL') throw new Error(id + ' ' + status + ' ' + String(actual));
    });
  }
});
