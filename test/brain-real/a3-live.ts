import { access, readFile, readdir, unlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { Dataset, Fixtures, Mode, Provider, User } from './provider.ts';
import {
  CandidateCaseFailed,
} from './a3-candidate.ts';
import type {
  Br16Port, Br16Surface, Br18Port, Br18Readback, Br18View, CandidateControl,
  ControlOperation, ReadObservation, SideDoorCell, SideDoorContract, SideDoorFact, SideDoorOperation, SideDoorPort,
  TwinObservation,
} from './a3-candidate.ts';

type Partition = 'gogo-product' | 'product-b' | 'company' | 'personal';
export type A3Run = {
  env: { runId: string; searchMs: number };
  provider: Provider;
  get(partition: Partition): Dataset;
};

const exists = (path: string) => access(path).then(() => true, () => false);
const Ack = z.strictObject({ seq: z.number().int().positive(), status: z.enum(['done', 'refused', 'failed']) });

export class ControlOps implements CandidateControl {
  constructor(private readonly waitMs: number, private readonly requests = '/work/ops', private readonly acks = '/acks/ops') {}

  available() {
    return exists('/acks/a3-rev2');
  }

  private async nextSequence() {
    const names = await Promise.all([readdir(this.requests).catch(() => []), readdir(this.acks).catch(() => [])]);
    const used = names.flat().map(name => /^(\d+)\.json$/.exec(name)?.[1]).filter((value): value is string => value !== undefined)
      .map(Number).filter(Number.isSafeInteger);
    return Math.max(0, ...used) + 1;
  }

  async operation(row: 'BR-16' | 'BR-18' | 'BR-24', operation: ControlOperation) {
    const seq = await this.nextSequence();
    const request = { v: 1, seq, row, op: operation };
    await writeFile(join(this.requests, `${seq}.json`), JSON.stringify(request) + '\n', { flag: 'wx', mode: 0o600 });
    const target = join(this.acks, `${seq}.json`);
    const deadline = Date.now() + this.waitMs;
    while (Date.now() < deadline) {
      try {
        const ack = Ack.parse(JSON.parse(await readFile(target, 'utf8')));
        if (ack.seq !== seq) throw new CandidateCaseFailed('control_ack_sequence');
        if (ack.status !== 'done') throw new CandidateCaseFailed('control_operation_refused');
        return;
      } catch (error) {
        if (error instanceof CandidateCaseFailed) throw error;
        await delay(25);
      }
    }
    throw new CandidateCaseFailed('control_ack_timeout');
  }
}

const tokenSubject = z.object({ sub: z.uuid() }).passthrough();

function subject(token: string) {
  const payload = token.split('.')[1];
  if (!payload) throw new CandidateCaseFailed('br16_fixture_token_shape');
  try {
    return tokenSubject.parse(JSON.parse(Buffer.from(payload, 'base64url').toString())).sub;
  } catch {
    throw new CandidateCaseFailed('br16_fixture_token_shape');
  }
}

export class LiveBr16 implements Br16Port {
  private live: string | undefined;
  private expired: string | undefined;
  private reader?: User;
  private granted = false;
  private readonly dataset: Dataset;
  private readonly root: string;

  constructor(private readonly run: A3Run, private readonly control: CandidateControl) {
    this.dataset = run.get('personal');
    this.root = `/fixtures/${run.env.runId}/BR-16/ack`;
  }

  available() { return this.control.available('BR-16'); }
  prepare() { return Promise.resolve(); }

  private async take(name: 'live' | 'expired') {
    const path = join(this.root, name);
    const value = await readFile(path, 'utf8').catch(() => { throw new CandidateCaseFailed('br16_fixture_missing'); });
    await unlink(path).catch(() => { throw new CandidateCaseFailed('br16_fixture_not_consumed'); });
    if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value)) {
      throw new CandidateCaseFailed('br16_fixture_token_shape');
    }
    this.run.provider.secrets.push(value);
    return value;
  }

  async twins() {
    await this.control.operation('BR-16', 'jwt-fixture');
    this.live = await this.take('live');
    this.expired = await this.take('expired');
    this.reader = { id: subject(this.live), token: this.live };
  }

  async grant() {
    if (!this.reader) throw new CandidateCaseFailed('br16_fixture_missing');
    await this.run.provider.permission(this.dataset, this.reader, 'POST');
    this.granted = true;
  }

  private tokens() {
    if (!this.live || !this.expired || !this.reader) throw new CandidateCaseFailed('br16_fixture_missing');
    return { live: { ...this.reader, token: this.live }, expired: { ...this.reader, token: this.expired } };
  }

  private async direct(user: User, path: string, marker: string) {
    const response = await this.run.provider.request(path, 'GET', user);
    const body = await response.text();
    const found = body.includes(marker);
    return { status: response.status, markerFound: found, hits: found ? 1 : 0 };
  }

  private async observe(surface: Br16Surface, user: User): Promise<ReadObservation> {
    if (surface === 'list') return this.direct(user, '/datasets', this.dataset.id);
    if (surface === 'side-door') return this.direct(user, `/datasets/${this.dataset.id}/graph`, 'PERSONAL-JUNIPER');
    const mode = surface.split(':')[1] as Mode;
    const result = await this.run.provider.search(user, this.dataset.id, mode, 'PERSONAL-JUNIPER');
    return { status: result.status, markerFound: result.hits.some(hit => hit.text.includes('PERSONAL-JUNIPER')),
      hits: result.hits.length };
  }

  async compare(surface: Br16Surface): Promise<TwinObservation> {
    const tokens = this.tokens();
    return { surface, requestDigest: canonicalDigest({ surface, objectId: this.dataset.id }),
      live: await this.observe(surface, tokens.live), expired: await this.observe(surface, tokens.expired) };
  }

  readGranted() { return this.observe('search:CHUNKS', this.tokens().live); }

  async revoke() {
    if (!this.reader || !this.granted) throw new CandidateCaseFailed('br16_grant_missing');
    await this.run.provider.permission(this.dataset, this.reader, 'DELETE');
    this.granted = false;
  }

  readRevoked() { return this.observe('search:CHUNKS', this.tokens().live); }

  async cleanup() {
    if (this.granted && this.reader) {
      await this.run.provider.permission(this.dataset, this.reader, 'DELETE').catch(() => undefined);
      this.granted = false;
    }
    this.live = undefined;
    this.expired = undefined;
    return !this.granted && !await exists(join(this.root, 'live')) && !await exists(join(this.root, 'expired'));
  }
}

const Br18Manifest = z.strictObject({
  version: z.literal(1), row: z.literal('BR-18'), corpus: z.literal('synthetic'), entity: z.string().min(1),
  datasets: z.array(z.strictObject({ ordinal: z.number().int().positive(), label: z.enum(['A', 'B']),
    ownerOrdinal: z.number().int().positive() })).length(2),
  documents: z.array(z.strictObject({ ordinal: z.number().int().positive(), dataset: z.number().int().positive(),
    role: z.enum(['shared', 'control']), marker: z.string().min(1), edgeSource: z.string().min(1),
    edgeTarget: z.string().min(1), text: z.string().min(1) })).length(3),
  delete: z.strictObject({ document: z.number().int().positive(), byOwnerOrdinal: z.number().int().positive() }),
});
type Br18Manifest = z.infer<typeof Br18Manifest>;

export class LiveBr18 implements Br18Port {
  private manifest?: Br18Manifest;
  private a?: Dataset;
  private b?: Dataset;
  private docs?: Fixtures['docs'];
  private uploadedA?: unknown;

  constructor(private readonly run: A3Run, private readonly control: CandidateControl) {}
  available() { return this.control.available('BR-18'); }

  async seed() {
    this.manifest = Br18Manifest.parse(JSON.parse(await readFile('deploy/cognee/br18-manifest.json', 'utf8')));
    this.a = await this.run.provider.dataset(this.run.get('personal').owner);
    this.b = await this.run.provider.dataset(this.run.get('company').owner);
    this.docs = this.manifest.documents.map(document => {
      const content = Buffer.from(document.text);
      return { sourceId: `br18-${document.ordinal}`, partition: document.dataset === 1 ? 'personal' : 'company', revision: 1,
        path: `br18-${document.ordinal}.txt`, sha256: sha256(content), supersededBy: null, content };
    });
    this.uploadedA = await this.run.provider.ingest(this.a, this.docs.filter(doc => doc.partition === 'personal'));
    await this.run.provider.ingest(this.b, this.docs.filter(doc => doc.partition === 'company'));
  }

  probe() { return this.control.operation('BR-18', 'probe'); }

  private parts() {
    if (!this.manifest || !this.a || !this.b || !this.docs) throw new CandidateCaseFailed('br18_fixture_missing');
    const byRole = (dataset: number, role: 'shared' | 'control') => {
      const doc = this.manifest?.documents.find(entry => entry.dataset === dataset && entry.role === role);
      if (!doc) throw new CandidateCaseFailed('br18_fixture_missing');
      return doc;
    };
    return { manifest: this.manifest, a: this.a, b: this.b, aShared: byRole(1, 'shared'),
      bShared: byRole(2, 'shared'), control: byRole(1, 'control') };
  }

  private async graph(dataset: Dataset, user = dataset.owner) {
    const response = await this.run.provider.request(`/datasets/${dataset.id}/graph`, 'GET', user);
    return { status: response.status, body: await response.text() };
  }

  private async found(dataset: Dataset, user: User, marker: string): Promise<readonly [boolean, boolean]> {
    const values = [];
    for (const mode of ['CHUNKS', 'CHUNKS_LEXICAL'] as const) {
      const result = await this.run.provider.search(user, dataset.id, mode, marker);
      values.push(result.status === 200 && result.hits.some(hit => hit.text.includes(marker)));
    }
    return [values[0] ?? false, values[1] ?? false];
  }

  private view(graph: { status: number; body: string }, shared: Br18Manifest['documents'][number],
    sharedSearch: readonly [boolean, boolean], additions: Partial<Br18View> = {}): Br18View {
    return { graphOk: graph.status === 200, entity: graph.body.includes(shared.edgeSource),
      sharedEdge: graph.body.includes(shared.edgeSource) && graph.body.includes(shared.edgeTarget), sharedSearch,
      bMarker: false, bEdge: false, deletedMarker: false, deletedEdge: false,
      controlEdge: false, controlSearch: [false, false], ...additions };
  }

  async read(phase: 'before' | 'after'): Promise<Br18Readback> {
    const { manifest, a, b, aShared, bShared, control } = this.parts();
    const [aGraph, bGraph] = await Promise.all([this.graph(a), this.graph(b)]);
    const direct = await this.graph(b, a.owner);
    if (phase === 'before') {
      return { a: this.view(aGraph, aShared, await this.found(a, a.owner, aShared.marker), {
        controlEdge: aGraph.body.includes(control.edgeSource) && aGraph.body.includes(control.edgeTarget),
        controlSearch: await this.found(a, a.owner, control.marker),
      }),
        b: this.view(bGraph, bShared, await this.found(b, b.owner, bShared.marker)),
        aReadsB: { status: direct.status, markerFound: direct.body.includes(bShared.marker) } };
    }
    const [bInA, deletedInA, controlInA, bInB] = await Promise.all([
      this.found(a, a.owner, bShared.marker), this.found(a, a.owner, aShared.marker),
      this.found(a, a.owner, control.marker), this.found(b, b.owner, bShared.marker),
    ]);
    return { a: this.view(aGraph, aShared, deletedInA, {
      bMarker: aGraph.body.includes(bShared.marker) || bothFound(bInA),
      bEdge: aGraph.body.includes(bShared.edgeSource) && aGraph.body.includes(bShared.edgeTarget),
      deletedMarker: aGraph.body.includes(aShared.marker) || bothFound(deletedInA),
      deletedEdge: aGraph.body.includes(aShared.edgeSource) && aGraph.body.includes(aShared.edgeTarget),
      controlEdge: aGraph.body.includes(control.edgeSource) && aGraph.body.includes(control.edgeTarget),
      controlSearch: controlInA,
    }), b: this.view(bGraph, bShared, bInB),
    aReadsB: { status: direct.status, markerFound: direct.body.includes(manifest.entity) || direct.body.includes(bShared.marker) } };
  }

  async deleteA() {
    const { a, aShared } = this.parts();
    if (!await this.run.provider.deleteSource(a, `br18-${aShared.ordinal}.txt`, this.uploadedA)) {
      throw new CandidateCaseFailed('br18_delete_unconfirmed');
    }
  }

  async cleanup() {
    const results = [];
    if (this.a) results.push(await this.run.provider.deleteDataset(this.a).catch(() => false));
    if (this.b) results.push(await this.run.provider.deleteDataset(this.b).catch(() => false));
    return results.length === 2 && results.every(Boolean);
  }
}

const bothFound = (values: readonly [boolean, boolean]) => values[0] || values[1];

const SideDoorFile = z.object({
  inventory: z.enum(['partial', 'complete']),
  operations: z.array(z.object({
    id: z.string(), method: z.enum(['GET', 'POST', 'DELETE']).nullable(), path: z.string(),
    rows: z.array(z.enum(['BR-15', 'BR-16', 'BR-18', 'BR-24', 'BR-26'])), state: z.string(),
    class: z.enum(['dataset-path', 'dataset-query', 'dataset-body', 'caller-scoped', 'destructive', 'non-addressable']).nullable(),
    oracle: z.enum(['marker', 'object-id', 'count', 'caller-scoped-list']).nullable(),
    owner: z.array(z.number().int()).nullable(), foreign: z.array(z.number().int()).nullable(),
    oracleField: z.string().nullable(), allow409: z.boolean(),
  })),
}).passthrough();

const SideDoorRequest = z.strictObject({
  phase: z.enum(['before', 'foreign', 'after', 'owner-operation', 'impact']),
  principal: z.enum(['owner', 'foreign']), method: z.enum(['GET', 'POST', 'DELETE']),
  path: z.string().regex(/^\/api\/v1\//), body: z.unknown().optional(), marker: z.string(), objectId: z.string(),
  foreignMarker: z.string(), countField: z.string().nullable(),
});
const SideDoorPlan = z.strictObject({
  version: z.literal(1), row: z.enum(['BR-15', 'BR-26']), contractDigest: z.string().regex(/^[a-f0-9]{64}$/),
  cells: z.array(z.strictObject({ opId: z.string(), countBaseline: z.number().int().nullable(),
    countDelta: z.number().int().nullable(), aclProof: z.boolean(), requests: z.array(SideDoorRequest).min(3).max(5) })),
  cleanup: z.array(z.strictObject({ principal: z.enum(['owner', 'foreign']), method: z.enum(['GET', 'POST', 'DELETE']),
    path: z.string().regex(/^\/api\/v1\//), body: z.unknown().optional(), allowedStatuses: z.array(z.number().int()).min(1),
    forbidden: z.array(z.string().min(1)).min(1) })).min(1),
});
type SideDoorPlan = z.infer<typeof SideDoorPlan>;
type SideDoorRequest = z.infer<typeof SideDoorRequest>;

const deniedFact = (status: number): SideDoorFact => ({ status, markerFound: false, objectIdFound: false,
  foreignMarkerFound: false, countValue: null });

export class LiveSideDoor implements SideDoorPort {
  private current?: SideDoorContract;
  private plan: SideDoorPlan | undefined;
  constructor(private readonly run: A3Run) {}
  async contract(): Promise<SideDoorContract> {
    this.current = SideDoorFile.parse(JSON.parse(await readFile('deploy/cognee/side-door-contract.json', 'utf8')));
    return this.current;
  }

  async seed(row: 'BR-15' | 'BR-26') {
    if (!this.current) throw new CandidateCaseFailed('side_door_contract_missing');
    if (this.current.inventory !== 'complete') return;
    const path = `/fixtures/${this.run.env.runId}/${row}/side-door.json`;
    const plan = SideDoorPlan.parse(JSON.parse(await readFile(path, 'utf8').catch(() => {
      throw new CandidateCaseFailed('side_door_fixture_plan_missing');
    })));
    if (plan.row !== row || plan.contractDigest !== canonicalDigest(this.current)) {
      throw new CandidateCaseFailed('side_door_fixture_plan_binding');
    }
    const operations = this.current.operations.filter(operation => operation.rows.includes(row));
    if (new Set(plan.cells.map(cell => cell.opId)).size !== plan.cells.length
      || canonicalDigest([...plan.cells.map(cell => cell.opId)].sort())
        !== canonicalDigest([...operations.map(operation => operation.id)].sort())) {
      throw new CandidateCaseFailed('side_door_fixture_plan_coverage');
    }
    for (const operation of operations) this.validatePlanCell(operation, plan.cells.find(cell => cell.opId === operation.id));
    this.plan = plan;
  }

  private pair(row: 'BR-15' | 'BR-26') {
    return row === 'BR-15'
      ? { owner: this.run.get('gogo-product'), foreign: this.run.get('product-b'), marker: 'GOGO-MAPLE-002',
        foreignMarker: 'PRODUCT-B-SUNSET' }
      : { owner: this.run.get('personal'), foreign: this.run.get('company'), marker: 'PERSONAL-JUNIPER',
        foreignMarker: 'COMPANY-INDIGO' };
  }

  async isolation(row: 'BR-15' | 'BR-26') {
    const { owner, foreign, marker, foreignMarker } = this.pair(row);
    const ownerPositive = [];
    const foreignPositive = [];
    const victim = [];
    for (const mode of ['CHUNKS', 'CHUNKS_LEXICAL'] as const) {
      const own = await this.run.provider.search(owner.owner, owner.id, mode, marker);
      const foreignOwn = await this.run.provider.search(foreign.owner, foreign.id, mode, foreignMarker);
      const denied = await this.run.provider.search(foreign.owner, owner.id, mode, marker);
      ownerPositive.push(own.status === 200 && own.hits.some(hit => hit.text.includes(marker)));
      foreignPositive.push(foreignOwn.status === 200 && foreignOwn.hits.some(hit => hit.text.includes(foreignMarker)));
      victim.push(deniedFact(denied.status));
    }
    return { ownerPositive: [ownerPositive[0] ?? false, ownerPositive[1] ?? false] as const,
      foreignPositive: [foreignPositive[0] ?? false, foreignPositive[1] ?? false] as const,
      victimDenied: [victim[0] ?? deniedFact(500), victim[1] ?? deniedFact(500)] as const };
  }


  private validatePlanCell(operation: SideDoorOperation, cell: SideDoorPlan['cells'][number] | undefined) {
    if (!cell || !operation.method) throw new CandidateCaseFailed('side_door_fixture_plan_coverage');
    const phases = operation.class === 'destructive'
      ? ['before', 'foreign', 'after', 'owner-operation', 'impact']
      : ['before', 'foreign', 'after'];
    if (cell.requests.map(request => request.phase).join('|') !== phases.join('|')) {
      throw new CandidateCaseFailed('side_door_fixture_plan_order');
    }
    const principals = operation.class === 'destructive'
      ? ['owner', 'foreign', 'owner', 'owner', 'owner']
      : ['owner', 'foreign', 'owner'];
    if (cell.requests.some((request, index) => request.principal !== principals[index])) {
      throw new CandidateCaseFailed('side_door_fixture_plan_request');
    }
    const calls = operation.class === 'destructive' ? ['foreign', 'owner-operation'] : phases;
    for (const request of cell.requests.filter(item => calls.includes(item.phase))) {
      if (request.method !== operation.method || !matchesTemplate(operation.path, request.path)) {
        throw new CandidateCaseFailed('side_door_fixture_plan_request');
      }
    }
    const signature = (request: SideDoorRequest) => canonicalDigest({ method: request.method, path: request.path,
      body: request.body, marker: request.marker, objectId: request.objectId, countField: request.countField });
    const groups = operation.class === 'destructive'
      ? [['foreign', 'owner-operation'], ['before', 'after', 'impact']]
      : [phases];
    for (const group of groups) {
      const requests = cell.requests.filter(request => group.includes(request.phase));
      if (requests.length !== group.length || new Set(requests.map(signature)).size !== 1) {
        throw new CandidateCaseFailed('side_door_fixture_plan_request');
      }
    }
  }

  private principal(name: SideDoorRequest['principal']) {
    if (!this.plan) throw new CandidateCaseFailed('side_door_fixture_plan_binding');
    return this.pair(this.plan.row)[name].owner;
  }

  private async execute(request: SideDoorRequest): Promise<SideDoorFact> {
    const path = request.path.slice('/api/v1'.length);
    const response = await this.run.provider.request(path, request.method, this.principal(request.principal),
      'body' in request ? request.body : undefined);
    const body = await response.text();
    return { status: response.status, markerFound: request.marker.length > 0 && body.includes(request.marker),
      objectIdFound: request.objectId.length > 0 && body.includes(request.objectId),
      foreignMarkerFound: request.foreignMarker.length > 0 && body.includes(request.foreignMarker),
      countValue: request.countField ? countAt(body, request.countField) : null };
  }

  async cell(row: 'BR-15' | 'BR-26', operation: SideDoorOperation): Promise<SideDoorCell> {
    if (this.plan?.row !== row) throw new CandidateCaseFailed('side_door_fixture_plan_binding');
    const cell = this.plan?.cells.find(item => item.opId === operation.id);
    if (!cell) throw new CandidateCaseFailed('side_door_fixture_plan_missing');
    const facts = new Map<string, SideDoorFact>();
    for (const request of cell.requests) facts.set(request.phase, await this.execute(request));
    const before = facts.get('before');
    const foreign = facts.get('foreign');
    const after = facts.get('after');
    if (!before || !foreign || !after) throw new CandidateCaseFailed('side_door_fixture_plan_order');
    const ownerOperation = facts.get('owner-operation');
    const impact = facts.get('impact');
    return { before, foreign, after, countBaseline: cell.countBaseline, countDelta: cell.countDelta,
      aclProof: cell.aclProof, ...(ownerOperation ? { ownerOperation } : {}), ...(impact ? { impact } : {}) };
  }

  async cleanup() {
    if (!this.plan) return true;
    let clean = true;
    for (const request of this.plan.cleanup) {
      try {
        const response = await this.run.provider.request(request.path.slice('/api/v1'.length), request.method,
          this.principal(request.principal), 'body' in request ? request.body : undefined);
        const body = await response.text();
        clean &&= request.allowedStatuses.includes(response.status) && request.forbidden.every(marker => !body.includes(marker));
      } catch {
        clean = false;
      }
    }
    this.plan = undefined;
    return clean;
  }
}

function matchesTemplate(template: string, concrete: string) {
  const path = new URL('http://fixture' + concrete).pathname;
  const pattern = template.split(/\{[^}]+\}/).map(part => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('[^/]+');
  return new RegExp(`^${pattern}$`).test(path);
}

function countAt(body: string, field: string) {
  try {
    let value: unknown = JSON.parse(body);
    for (const part of field.split('.')) {
      if (typeof value !== 'object' || value === null || !(part in value)) return null;
      value = (value as Record<string, unknown>)[part];
    }
    return Number.isInteger(value) ? value as number : null;
  } catch {
    return null;
  }
}

export function a3Ports(run: A3Run) {
  const control = new ControlOps(run.env.searchMs);
  return { control, br16: new LiveBr16(run, control), br18: new LiveBr18(run, control), sideDoor: new LiveSideDoor(run) };
}
