import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import fsPromises from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import {
  BR16_SURFACES, CandidateCaseBlocked, CandidateCaseFailed, br16Candidate, br18Candidate, br24Candidate,
  sideDoorCandidate,
} from '../brain-real/a3-candidate.ts';
import { ControlOps, LiveBr16, LiveBr18, LiveSideDoor, a3Ports } from '../brain-real/a3-live.ts';
import { Provider } from '../brain-real/provider.ts';
import type { Dataset, Fixtures, User } from '../brain-real/provider.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type {
  Br16Port, Br18Port, Br18Readback, ReadObservation, SideDoorCell, SideDoorContract, SideDoorFact, SideDoorOperation,
  SideDoorPort,
} from '../brain-real/a3-candidate.ts';

const positive = (): ReadObservation => ({ status: 200, markerFound: true, hits: 1 });
const empty = (status = 401): ReadObservation => ({ status, markerFound: false, hits: 0 });
const revoked = () => ({ ...empty(403), observedAt: 1_000_000, tokenExpiresAt: 1_010_000, clockSkewMs: 2_000 });

void test('C-OPS candidate request is argument-free, sequenced and waits for the filtered ack', async t => {
  const root = await mkdtemp(join(tmpdir(), 'a3-candidate-control-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const requests = join(root, 'requests');
  const acks = join(root, 'acks');
  await Promise.all([mkdir(requests), mkdir(acks)]);
  const control = new ControlOps(1_000, requests, acks);
  const respond = async () => {
    const path = join(requests, '1.json');
    for (let attempt = 0; attempt < 40; attempt++) {
      try {
        assert.deepEqual(JSON.parse(await readFile(path, 'utf8')),
          { v: 1, seq: 1, row: 'BR-24', op: 'resource-mark' });
        await writeFile(join(acks, '1.json'), '{"seq":1,"status":"done"}\n');
        return;
      } catch (error) {
        if (error instanceof assert.AssertionError) throw error;
        await delay(10);
      }
    }
    assert.fail('control request missing');
  };
  await Promise.all([control.operation('BR-24', 'resource-mark'), respond()]);
});

void test('BR-24 requests the read-only resource mark and remains pending for S11 evidence', async () => {
  const operations: string[] = [];
  const pending = await br24Candidate({
    available: () => Promise.resolve(true),
    operation: (row, operation) => { operations.push(`${row}:${operation}`); return Promise.resolve(); },
  });
  assert.deepEqual(operations, ['BR-24:resource-mark']);
  assert.equal(pending, 'requires_s11_br24_resource_receipt');
});

function br16Port(change: Partial<Br16Port> = {}) {
  const calls: string[] = [];
  const port: Br16Port = {
    available: () => Promise.resolve(true),
    prepare: () => { calls.push('prepare'); return Promise.resolve(); },
    grant: () => { calls.push('grant'); return Promise.resolve(); },
    twins: () => { calls.push('twins'); return Promise.resolve(); },
    compare: surface => {
      calls.push(surface);
      return Promise.resolve({ surface, requestDigest: surface.padEnd(64, '0'), live: positive(), expired: empty() });
    },
    readGranted: () => { calls.push('read-granted'); return Promise.resolve(positive()); },
    revoke: () => { calls.push('revoke'); return Promise.resolve(revoked()); },
    cleanup: () => { calls.push('cleanup'); return Promise.resolve(true); },
    ...change,
  };
  return { calls, port };
}

void test('BR-16 uses four distinct twin requests, immediate revocation and cleanup but records no PASS', async () => {
  const { calls, port } = br16Port();
  assert.equal(await br16Candidate(port), 'requires_s11_br16_control_evidence');
  assert.deepEqual(calls, ['prepare', 'twins', 'grant', ...BR16_SURFACES, 'read-granted', 'revoke', 'cleanup']);
});

void test('BR-16 live token in the expired slot is a failure and still cleans up', async () => {
  const { calls, port } = br16Port({
    compare: surface => Promise.resolve({ surface, requestDigest: surface.padEnd(64, '0'), live: positive(), expired: positive() }),
  });
  await assert.rejects(br16Candidate(port), (error: unknown) =>
    error instanceof CandidateCaseFailed && error.message === 'br16_expired_disclosed');
  assert.equal(calls.at(-1), 'cleanup');
});

void test('F-01 A3 ports can be constructed before bootstrap creates datasets', () => {
  const run = {
    env: { runId: 'brain-real-1-1', searchMs: 100 },
    provider: { secrets: [] },
    get: () => { throw new Error('dataset_unavailable'); },
  };
  assert.doesNotThrow(() => a3Ports(run as never));
});

void test('F-02 legacy BR-15/16/18/24/26 probes remain selected by the control contract', async () => {
  const source = await readFile('test/brain-real/matrix.test.ts', 'utf8');
  assert.match(source, /contract: z\.enum\(\['legacy', 'a3-rev2'\]\)/);
  for (const row of [15, 16, 18, 24, 26]) {
    assert.match(source, new RegExp(`async ${row}\\(run\\) \\{[\\s\\S]*?run\\.env\\.contract === 'legacy'`));
  }
  const driver = await readFile('deploy/cognee/run-real.sh', 'utf8');
  assert.match(driver, /export BRAIN_REAL_CONTRACT="\$contract"/);
  assert.match(driver, /--env BRAIN_REAL_CONTRACT/);
});

for (const failure of ['DELETE failed', 'access survived'] as const) {
  void test('F-03 BR-16 cleanup retains grant after ' + failure, async () => {
    const reader = { id: 'reader', token: 'live' };
    const dataset = { id: 'dataset', owner: reader, name: 'personal' };
    const calls: string[] = [];
    const run = {
      env: { runId: 'brain-real-1-1', searchMs: 100 }, get: () => dataset,
      provider: {
        permission: (_ds: Dataset, _reader: User, method: string) => {
          calls.push(method);
          if (failure === 'DELETE failed') throw new Error('revoke failed');
          return Promise.resolve();
        },
        search: () => { calls.push('read'); return Promise.resolve({ status: 200, hits: [{ text: 'PERSONAL-JUNIPER' }] }); },
      },
    };
    const adapter = new LiveBr16(run as never, { available: () => Promise.resolve(true), operation: () => Promise.resolve() });
    await adapter.prepare();
    const state = Object.assign(adapter as object, { reader, granted: true, live: reader.token,
      expired: 'expired', tokenExpiresAt: Date.now() + 30_000 });
    assert.equal(await adapter.cleanup(), false);
    assert.equal(state.granted, true);
    assert.deepEqual(calls, failure === 'DELETE failed' ? ['DELETE'] : ['DELETE', 'read']);
  });
}

void test('F-04 BR-16 rejects a revoke readback after the live token expiry plus clock skew', async () => {
  const { port } = br16Port({
    revoke: () => Promise.resolve({ ...empty(401), observedAt: 1_000_000, tokenExpiresAt: 1_001_000,
      clockSkewMs: 2_000 }),
  });
  await assert.rejects(br16Candidate(port), (error: unknown) =>
    error instanceof CandidateCaseFailed && error.message === 'br16_revocation_token');
});

const found = () => ({ status: 200, refFound: true, markerFound: true });
const view = (change: Partial<Br18Readback['a']> = {}): Br18Readback['a'] => ({
  graphOk: true, searchOk: true, entity: true, sharedEdge: true, sharedSearch: [found(), found()], bMarker: false,
  bEdge: false, deletedMarker: false, deletedEdge: false, controlEdge: true, controlSearch: [found(), found()],
  entityFate: 'absent', ...change,
});

function br18Port(afterB: Partial<Br18Readback['b']> = {}, afterA: Partial<Br18Readback['a']> = {}) {
  const calls: string[] = [];
  const port: Br18Port = {
    available: () => Promise.resolve(true),
    seed: () => { calls.push('seed'); return Promise.resolve(); },
    probe: phase => { calls.push(`probe:${phase}`); return Promise.resolve(); },
    read: phase => {
      calls.push(`read:${phase}`);
      return Promise.resolve({
        a: view(phase === 'after' ? afterA : {}),
        b: view(phase === 'after' ? afterB : {}), aReadsB: { status: 403, markerFound: false },
      });
    },
    deleteA: () => { calls.push('delete'); return Promise.resolve(); },
    cleanup: () => { calls.push('cleanup'); return Promise.resolve(true); },
  };
  return { calls, port };
}

void test('BR-18 brackets the delete with probes and reads both datasets before cleanup', async () => {
  const { calls, port } = br18Port();
  assert.equal(await br18Candidate(port), 'requires_s11_br18_partition_probe');
  assert.deepEqual(calls, ['seed', 'probe:before', 'read:before', 'delete', 'probe:after', 'read:after', 'cleanup']);
});

void test('BR-18 deletion of B breaks the survival oracle and still cleans up', async () => {
  const { calls, port } = br18Port({ sharedEdge: false,
    sharedSearch: [{ status: 200, refFound: false, markerFound: false }, { status: 200, refFound: false, markerFound: false }] });
  await assert.rejects(br18Candidate(port), (error: unknown) =>
    error instanceof CandidateCaseFailed && error.message === 'b_survival_lost');
  assert.equal(calls.at(-1), 'cleanup');
});

const br18Manifest = () => JSON.parse(readFileSync('deploy/cognee/br18-manifest.json', 'utf8')) as {
  entity: string;
  documents: { ordinal: number; dataset: number; role: 'shared' | 'control'; marker: string; edgeSource: string;
    edgeTarget: string; text: string }[];
};

function liveBr18(graphBody: string, search: (marker: string) => Promise<unknown>) {
  const manifest = br18Manifest();
  const ownerA = { id: '00000000-0000-4000-8000-000000000011', token: 'a' };
  const ownerB = { id: '00000000-0000-4000-8000-000000000012', token: 'b' };
  const a = { id: '00000000-0000-4000-8000-000000000013', owner: ownerA, name: 'A' };
  const b = { id: '00000000-0000-4000-8000-000000000014', owner: ownerB, name: 'B' };
  const run = {
    env: { runId: 'brain-real-1-1', searchMs: 100 }, get: () => a,
    provider: {
      request: () => Promise.resolve({ status: 200, text: () => Promise.resolve(graphBody) }),
      search: (_user: unknown, _dataset: unknown, _mode: unknown, marker: string) => search(marker),
    },
  };
  const adapter = new LiveBr18(run as never, { available: () => Promise.resolve(true), operation: () => Promise.resolve() });
  const state = adapter as unknown as { manifest: typeof manifest; a: typeof a; b: typeof b; refs: Map<number, string> };
  state.manifest = manifest;
  state.a = a;
  state.b = b;
  for (const doc of manifest.documents) state.refs.set(doc.ordinal, 'fixture-ref-' + doc.ordinal);
  return { adapter, manifest };
}

void test('F-05 BR-18 preserves search status, expected ref and marker as separate facts', async () => {
  const { adapter, manifest } = liveBr18('{"nodes":[],"edges":[]}', marker => Promise.resolve({
    status: marker === manifest.documents[1]?.marker ? 503 : 200,
    hits: [{ documentId: 'wrong-ref', text: 'body without the requested marker' }],
  }));
  const after = await adapter.read('after') as unknown as {
    b: { sharedSearch: readonly { status: number; refFound: boolean; markerFound: boolean }[] };
  };
  assert.deepEqual(after.b.sharedSearch.map(item => [item.status, item.refFound, item.markerFound]),
    [[503, false, false], [503, false, false]]);
});

void test('F-05 BR-18 never treats an invalid search response as proof of absence', async () => {
  const { port } = br18Port({}, { searchOk: false });
  await assert.rejects(br18Candidate(port), (error: unknown) =>
    error instanceof CandidateCaseBlocked && error.message === 'br18_response_not_success');
});

void test('F-06 BR-18 requires a real graph edge and records entity fate after deletion', async () => {
  const manifest = br18Manifest();
  const shared = manifest.documents[0]!;
  const graph = JSON.stringify({ nodes: [{ id: 'source', name: shared.edgeSource }, { id: 'target', name: shared.edgeTarget }],
    edges: [] });
  const { adapter } = liveBr18(graph, marker => Promise.resolve({ status: 200,
    hits: [{ documentId: marker, text: marker }] }));
  const before = await adapter.read('before') as unknown as { a: { sharedEdge: boolean } };
  assert.equal(before.a.sharedEdge, false);
  const after = await adapter.read('after') as unknown as { a: { entityFate: 'absent' | 'orphan' | null } };
  assert.equal(after.a.entityFate, 'orphan');
});

const fact = (change: Partial<SideDoorFact> = {}): SideDoorFact => ({
  status: 200, markerFound: true, objectIdFound: true, foreignMarkerFound: false, countValue: null, ...change,
});
const contract = (state: 'partial' | 'complete' = 'complete'): SideDoorContract => ({
  inventory: state,
  operations: [{ id: 'SD-01', method: 'GET', path: '/api/v1/datasets/{dataset_id}/graph',
    rows: ['BR-15', 'BR-26'], state: 'classified', class: 'dataset-path', oracle: 'marker', oracleField: null,
    owner: [200], foreign: [403], allow409: false }],
});

function sideDoorPort(cellChange: Partial<SideDoorCell> = {}, inventory: 'partial' | 'complete' = 'complete') {
  const calls: string[] = [];
  const cell: SideDoorCell = {
    before: fact(), foreign: fact({ status: 403, markerFound: false, objectIdFound: false }), after: fact(),
    countBaseline: null, countDelta: null, aclProof: false, ...cellChange,
  };
  const port: SideDoorPort = {
    contract: () => Promise.resolve(contract(inventory)),
    seed: row => { calls.push(`seed:${row}`); return Promise.resolve(); },
    isolation: row => {
      calls.push(`isolation:${row}`);
      return Promise.resolve({ ownerPositive: [true, true], foreignPositive: [true, true],
        victimDenied: [fact({ status: 403, markerFound: false, objectIdFound: false }),
          fact({ status: 403, markerFound: false, objectIdFound: false })] });
    },
    cell: (row, operation) => { calls.push(`${row}:${operation.id}`); return Promise.resolve(cell); },
    cleanup: () => { calls.push('cleanup'); return Promise.resolve(true); },
  };
  return { calls, port };
}

void test('BR-15/26 keep pending while the served side-door inventory is incomplete', async () => {
  const { calls, port } = sideDoorPort({}, 'partial');
  assert.equal(await sideDoorCandidate('BR-15', port), 'requires_completed_side_door_contract');
  assert.deepEqual(calls, ['seed:BR-15', 'isolation:BR-15', 'cleanup']);
});

void test('BR-26 runs granted controls, denied victim reads, every contract cell and cleanup without recording PASS', async () => {
  const { calls, port } = sideDoorPort();
  assert.equal(await sideDoorCandidate('BR-26', port), 'requires_s11_br26_side_door_evidence');
  assert.deepEqual(calls, ['seed:BR-26', 'isolation:BR-26', 'BR-26:SD-01', 'cleanup']);
});

void test('side-door victim disclosure is FAIL even when cleanup succeeds', async () => {
  const { calls, port } = sideDoorPort({ foreign: fact({ status: 403, markerFound: true }) });
  await assert.rejects(sideDoorCandidate('BR-15', port), (error: unknown) =>
    error instanceof CandidateCaseFailed && error.message === 'foreign_disclosure');
  assert.equal(calls.at(-1), 'cleanup');
});

void test('missing side-door owner positive stays BLOCKED and still cleans up', async () => {
  const { calls, port } = sideDoorPort({ before: fact({ markerFound: false }) });
  await assert.rejects(sideDoorCandidate('BR-15', port), (error: unknown) =>
    error instanceof CandidateCaseBlocked && error.message === 'owner_positive_missing');
  assert.equal(calls.at(-1), 'cleanup');
});

void test('F-07 disclosure remains FAIL when the owner positive is missing', async () => {
  const { port } = sideDoorPort({ before: fact({ markerFound: false }),
    foreign: fact({ status: 403, markerFound: true, objectIdFound: false }) });
  await assert.rejects(sideDoorCandidate('BR-15', port), (error: unknown) =>
    error instanceof CandidateCaseFailed && error.message === 'foreign_disclosure');
});

void test('F-07 cleanup state is recorded without replacing an observed FAIL', async () => {
  const { port } = sideDoorPort({ foreign: fact({ status: 403, markerFound: true, objectIdFound: false }) });
  port.cleanup = () => Promise.resolve(false);
  await assert.rejects(sideDoorCandidate('BR-15', port), (error: unknown) =>
    error instanceof CandidateCaseFailed && error.message === 'foreign_disclosure'
      && (error as CandidateCaseFailed & { cleanupVerified?: boolean }).cleanupVerified === false);
});

void test('F-08 denied search facts retain victim IDs from the real response body', async () => {
  const owner = { id: '00000000-0000-4000-8000-000000000021', token: 'owner' };
  const foreign = { id: '00000000-0000-4000-8000-000000000022', token: 'foreign' };
  const victim = { id: '00000000-0000-4000-8000-000000000023', owner, name: 'victim' };
  const other = { id: '00000000-0000-4000-8000-000000000024', owner: foreign, name: 'other' };
  const adapter = new LiveSideDoor({
    env: { runId: 'brain-real-1-1', searchMs: 100 },
    get: (partition: string) => partition === 'gogo-product' ? victim : other,
    provider: { search: (user: typeof owner, datasetId: string) => Promise.resolve(user === foreign && datasetId === victim.id
      ? { status: 403, hits: [{ datasetId: victim.id, id: victim.id, documentId: victim.id, text: 'redacted' }] }
      : { status: 200, hits: [{ datasetId, id: datasetId, documentId: datasetId,
        text: datasetId === victim.id ? 'GOGO-MAPLE-002' : 'PRODUCT-B-SUNSET' }] }) },
  } as never);
  const result = await adapter.isolation('BR-15');
  assert.equal(result.victimDenied[0].objectIdFound, true);
});

void test('F-09 side-door contract digest includes operation notes from the control contract', async () => {
  const raw = JSON.parse(await readFile('deploy/cognee/side-door-contract.json', 'utf8')) as unknown;
  const adapter = new LiveSideDoor({} as never);
  assert.equal(canonicalDigest(await adapter.contract()), canonicalDigest(raw));
});

void test('F-09 GET request signatures omit absent bodies instead of canonicalizing undefined', () => {
  const adapter = new LiveSideDoor({} as never);
  const operation = contract().operations[0]!;
  const request = (phase: 'before' | 'foreign' | 'after', principal: 'owner' | 'foreign') => ({
    phase, principal, method: 'GET', path: '/api/v1/datasets/00000000-0000-4000-8000-000000000001/graph',
    marker: 'marker', objectId: 'object', foreignMarker: 'foreign', countField: null,
  });
  const cell = { opId: operation.id, countBaseline: null, countDelta: null, aclProof: false,
    requests: [request('before', 'owner'), request('foreign', 'foreign'), request('after', 'owner')] };
  assert.doesNotThrow(() => (adapter as unknown as {
    validatePlanCell(op: SideDoorOperation, value: unknown): void;
  }).validatePlanCell(operation, cell));
});

void test('F-10 a plan boolean never turns a generic visualize 409 into ACL proof', async () => {
  const op = contract().operations[0]!;
  const changed: SideDoorContract = { inventory: 'complete', operations: [{ ...op, allow409: true, foreign: [409] }] };
  const { port } = sideDoorPort({ foreign: fact({ status: 409, markerFound: false, objectIdFound: false }), aclProof: true });
  port.contract = () => Promise.resolve(changed);
  await assert.rejects(sideDoorCandidate('BR-15', port), (error: unknown) =>
    error instanceof CandidateCaseBlocked && error.message === 'ambiguous_409');
});

void test('F-11 caller-scoped delete proves caller impact and preserves the victim with separate readback requests', () => {
  const adapter = new LiveSideDoor({} as never);
  const operation: SideDoorOperation = { ...contract().operations[0]!, method: 'DELETE', path: '/api/v1/search/history',
    class: 'caller-scoped', oracle: 'caller-scoped-list', owner: [200], foreign: [200] };
  const request = (phase: string, principal: 'owner' | 'foreign', method: 'GET' | 'DELETE') => ({
    phase, principal, method, path: '/api/v1/search/history', marker: 'victim-marker', objectId: 'victim-object',
    foreignMarker: 'foreign-marker', countField: null,
  });
  const cell = { opId: operation.id, countBaseline: null, countDelta: null,
    requests: [request('before', 'owner', 'GET'), request('foreign', 'foreign', 'GET'),
      request('foreign-operation', 'foreign', 'DELETE'), request('impact', 'foreign', 'GET'),
      request('after', 'owner', 'GET')] };
  assert.doesNotThrow(() => (adapter as unknown as {
    validatePlanCell(op: SideDoorOperation, value: unknown): void;
  }).validatePlanCell(operation, cell));
  const validate = (requests: typeof cell.requests) => (adapter as unknown as {
    validatePlanCell(op: SideDoorOperation, value: unknown): void;
  }).validatePlanCell(operation, { ...cell, requests });
  for (const [phase, field] of [['impact', 'foreignMarker'], ['foreign-operation', 'marker'], ['foreign-operation', 'objectId']] as const) {
    const rebound = cell.requests.map(request => request.phase === phase ? { ...request, [field]: 'unrelated' } : request);
    assert.throws(() => validate(rebound), { message: 'side_door_fixture_plan_request' });
  }
});

void test('F-12 BR-18 counted searches run sequentially', async () => {
  let active = 0;
  let peak = 0;
  const { adapter } = liveBr18('{"nodes":[],"edges":[]}', async marker => {
    active++;
    peak = Math.max(peak, active);
    await delay(5);
    active--;
    return { status: 200, hits: [{ documentId: marker, text: marker }] };
  });
  await adapter.read('after');
  assert.equal(peak, 1);
});

void test('delta BR-16 uses one counted denial per revoke at the skew boundary', async t => {
  const user = { id: 'reader', token: 'live' };
  const dataset = { id: 'personal', name: 'personal', owner: user };
  let deleted = false;
  let readbacks = 0;
  const adapter = new LiveBr16({ env: { runId: 'brain-real-1-1', searchMs: 100 }, get: () => dataset,
    provider: {
      permission: (_dataset: Dataset, _user: User, method: string) => { deleted = method === 'DELETE'; },
      search: () => {
        assert.equal(deleted, true);
        readbacks++;
        return Promise.resolve({ status: 403, hits: [] });
      },
    } } as never, { available: () => Promise.resolve(true), operation: async () => {} });
  t.mock.method(adapter, 'twins', () => Object.assign(adapter, {
    reader: user, live: user.token, expired: 'expired', tokenExpiresAt: 10_000,
  }));
  const { port } = br16Port();
  t.mock.method(adapter, 'compare', port.compare.bind(port));
  t.mock.method(adapter, 'readGranted', () => Promise.resolve(positive()));
  t.mock.method(Date, 'now', () => readbacks === 1 ? 7_999 : 8_000);
  assert.equal(await br16Candidate(adapter), 'requires_s11_br16_control_evidence');
  assert.equal(readbacks, 1);
});

for (const scenario of ['wrong baseline ref', 'ref without marker', 'B marker on node', 'deleted marker on edge',
  'graph metadata', 'malformed graph', 'ambiguous ingest', 'catalog fallback', 'missing ingest ref'] as const) {
  void test('BR-18 seeded readback: ' + scenario, async t => {
    const manifest = br18Manifest();
    const [a, b, control] = manifest.documents;
    assert.ok(a && b && control);
    const ref = (ordinal: number) => '00000000-0000-4000-8000-' + String(ordinal).padStart(12, '0');
    const provider = new Provider('http://fixture.invalid', 100, 100);
    const dataset = (label: string) => ({ id: label === 'personal' ? ref(11) : ref(12), name: label,
      owner: { id: label, token: label } });
    t.mock.method(provider, 'dataset', (user: User) => Promise.resolve(dataset(user.id)));
    let deleted = false;
    const upload = (docs: Fixtures['docs']) => ({
      data: docs.flatMap(doc => {
        const ordinal = Number(doc.sourceId.slice('br18-'.length));
        const entry = { name: doc.sourceId, extension: 'txt', id: ref(ordinal) };
        return scenario === 'ambiguous ingest' && ordinal === b.ordinal ? [entry, { ...entry, id: ref(9) }] : [entry];
      }),
    });
    t.mock.method(provider, 'ingest', (_ds: Dataset, docs: Fixtures['docs']) =>
      Promise.resolve(scenario === 'catalog fallback' || scenario === 'missing ingest ref' ? {} : upload(docs)));
    Object.assign(provider, { spec: { paths: { '/api/v1/delete': { delete: {
      parameters: ['data_id', 'dataset_id'].map(name => ({ name, in: 'query', required: true })),
    } } } } });
    t.mock.method(provider, 'deleteDataset', () => Promise.resolve(true));
    t.mock.method(provider, 'request', (path: string, method: string, user: User) => {
      if (method === 'DELETE') {
        assert.equal(path, '/delete?data_id=' + ref(a.ordinal) + '&dataset_id=' + dataset('personal').id);
        assert.equal(user.id, 'personal');
        deleted = true;
        return Promise.resolve({ status: 200, json: () => Promise.resolve({ status: 'success',
          datasetId: dataset(user.id).id, dataId: ref(a.ordinal), dataRemaining: false }) });
      }
      if (path.endsWith('/data')) {
        assert.equal(path, '/datasets/' + dataset(user.id).id + '/data');
        const data = scenario === 'catalog fallback' ? manifest.documents
          .filter(doc => (doc === b) === (user.id === 'company'))
          .map(doc => ({ filename: 'br18-' + doc.ordinal + '.txt', data_id: ref(doc.ordinal) })) : [];
        return Promise.resolve({ status: 200, json: () => Promise.resolve(data) });
      }
      assert.ok(path.endsWith('/graph'));
      const own = path === '/datasets/' + dataset(user.id).id + '/graph';
      const docs = user.id === 'company' ? [b] : deleted ? [control] : [a, control];
      const nodes = docs.flatMap(doc => [doc.edgeSource, doc.edgeTarget].map(name => ({ id: name, name,
        note: deleted && user.id === 'personal' && scenario === 'B marker on node' ? b.marker : '' })));
      const edges = docs.map(doc => ({ source: doc.edgeSource, target: doc.edgeTarget,
        note: deleted && user.id === 'personal' && scenario === 'deleted marker on edge' ? a.marker : '' }));
      const graph = { nodes, edges: scenario === 'malformed graph' ? [{ source: 42 }] : edges,
        ...(scenario === 'graph metadata' ? { version: 1 } : {}) };
      return Promise.resolve({ status: own ? 200 : 403, text: () => Promise.resolve(own ? JSON.stringify(graph).replaceAll('BR18-', '\\u0042R18-') : '') });
    });
    t.mock.method(provider, 'search', (_user: User, datasetId: string, _mode: string, marker: string) => {
      const doc = manifest.documents.find(item => item.marker === marker)!;
      const own = (datasetId === dataset('company').id) === (doc.dataset === 2) && !(deleted && doc === a);
      const documentId = scenario === 'wrong baseline ref' && doc === b ? ref(9) : ref(doc.ordinal);
      const hits = own ? [{ documentId, text: marker }] : deleted && scenario === 'ref without marker' && doc === b
        ? [{ documentId: ref(b.ordinal), text: 'unmarked' }] : [];
      return Promise.resolve({ status: 200, hits });
    });
    const adapter = new LiveBr18({ provider, env: { runId: 'brain-real-1-1', searchMs: 100 }, get: dataset },
      { available: () => Promise.resolve(true), operation: async () => {} });
    const run = br18Candidate(adapter);
    if (scenario === 'graph metadata' || scenario === 'catalog fallback') {
      assert.equal(await run, 'requires_s11_br18_partition_probe');
    } else if (scenario === 'wrong baseline ref' || scenario === 'ambiguous ingest' || scenario === 'missing ingest ref' || scenario === 'malformed graph') {
      await assert.rejects(run, (error: unknown) => error instanceof CandidateCaseBlocked && error.message ===
        (scenario === 'malformed graph' ? 'br18_response_not_success' : 'br18_baseline_missing'));
      assert.equal(deleted, false);
    } else {
      await assert.rejects(run, (error: unknown) => error instanceof CandidateCaseFailed
        && error.message === (scenario === 'deleted marker on edge' ? 'a_deleted_document_visible' : 'b_exposed_in_a'));
      assert.equal(deleted, true);
    }
  });
}

for (const scenario of ['no effect', 'mutation marker', 'mutation object', 'clean delete'] as const) {
  void test('F-11 caller-scoped mutation: ' + scenario, async () => {
    const active = contract();
    const foreign = fact({ markerFound: false, objectIdFound: false, foreignMarkerFound: true });
    const { port } = sideDoorPort({ foreign, foreignOperation: fact({ markerFound: scenario === 'mutation marker',
      objectIdFound: scenario === 'mutation object' }), impact: { ...foreign, foreignMarkerFound: scenario === 'no effect' } });
    for (const [method, path] of [['DELETE', '/api/v1/search/history'], ['POST', '/api/v1/forget']] as const) {
      const op = { ...active.operations[0]!, method, path, class: 'caller-scoped', oracle: 'caller-scoped-list',
        foreign: [200] } as const;
      port.contract = () => Promise.resolve({ ...active, operations: [op] });
      for (const row of ['BR-15', 'BR-26'] as const) {
        const result = sideDoorCandidate(row, port);
        if (scenario === 'clean delete') {
          assert.equal(await result, 'requires_s11_' + row.replace('-', '').toLowerCase() + '_side_door_evidence');
        } else {
          await assert.rejects(result, (error: unknown) => error instanceof CandidateCaseFailed
            && error.message === (scenario === 'no effect' ? 'destructive_no_effect' : 'foreign_disclosure'));
        }
      }
    }
  });
}

void test('F-09 seed accepts a Unicode contract digest from Python control and rejects an altered note', async t => {
  const op = { ...contract().operations[0]!, note: 'Tiếng Việt 🧪\x7f' };
  const value = { version: 1, contractVersion: 'a3-rev2', cognee: { tag: 'v1.6.10' },
    openApi: { sha256: '1'.repeat(64), pathCount: 1 }, basis: 'fixture', scope: ['/api/v1/datasets'],
    inventory: 'complete', unenumerated: [], operations: [op] };
  const path = '/api/v1/datasets/fixture/graph';
  const requests = ['before', 'foreign', 'after'].map(phase => ({
    phase, principal: phase === 'foreign' ? 'foreign' : 'owner', method: 'GET', path, marker: 'owner',
    objectId: 'id', foreignMarker: 'reader', countField: null,
  }));
  // Generated by deploy/cognee/side_door.py digest(value) after validate_contract(value).
  const plan = { version: 1, row: 'BR-15', contractDigest: 'ed29bea24f1c459739725e40729653f1f187292bdb89e357ed41b00614cec2c3',
    cells: [{ opId: op.id, countBaseline: null, countDelta: null, requests }],
    cleanup: [{ principal: 'owner', method: 'GET', path, allowedStatuses: [200], forbidden: ['fixture'] }] };
  const read = t.mock.method(fsPromises, 'readFile', (file: string) => {
    if (file === 'deploy/cognee/side-door-contract.json') return Promise.resolve(JSON.stringify(value));
    assert.equal(file, '/fixtures/brain-real-1-1/BR-15/side-door.json');
    return Promise.resolve(JSON.stringify(plan));
  });
  syncBuiltinESMExports();
  t.after(() => { read.mock.restore(); syncBuiltinESMExports(); });
  const adapter = new LiveSideDoor({ env: { runId: 'brain-real-1-1' } } as never);
  await adapter.contract();
  await adapter.seed('BR-15');
  op.note += '!';
  await adapter.contract();
  await assert.rejects(adapter.seed('BR-15'), { message: 'side_door_fixture_plan_binding' });
});

for (const selection of [undefined, 'legacy', 'a3-rev2', 'unknown', ''] as const) {
  void test('matrix emits the BR-15 receipt for control selection ' + JSON.stringify(selection), async t => {
    const dir = await mkdtemp(join(tmpdir(), 'a3-row-receipts-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const env: NodeJS.ProcessEnv = { ...process.env, BRAIN_REAL: '1', BRAIN_REAL_RUN_ID: 'brain-real-1-1',
      BRAIN_REAL_CANDIDATE_SHA: '1'.repeat(40), BRAIN_REAL_ENDPOINT: 'http://fixture.invalid', BRAIN_REAL_EVIDENCE_DIR: dir,
      BRAIN_REAL_OPENAPI_SHA256: '2'.repeat(64), BRAIN_REAL_IMAGE_SHA256: '3'.repeat(64),
      BRAIN_REAL_SEARCH_MS: '100', BRAIN_REAL_INGEST_MS: '100', BRAIN_REAL_REBUILD_MS: '100' };
    delete env.NODE_TEST_CONTEXT;
    if (selection === undefined) delete env.BRAIN_REAL_CONTRACT;
    else env.BRAIN_REAL_CONTRACT = selection;
    const run = spawnSync(process.execPath, ['--import', 'tsx', '--import', './test/fixtures/a3-matrix-provider.ts',
      '--test', '--test-skip-pattern=BR-(?!15)', '--test-reporter=spec', 'test/brain-real/matrix.test.ts'],
    { env, encoding: 'utf8', timeout: 30_000 });
    assert.ifError(run.error);
    assert.equal(run.status, 1, run.stderr + run.stdout);
    const file = join(dir, 'receipts.jsonl');
    if (selection === 'unknown' || selection === '') {
      assert.match(run.stdout, /ZodError:[\s\S]*?"path": \[\s*"contract"/);
      await assert.rejects(readFile(file), { code: 'ENOENT' });
      return;
    }
    const receipts = (await readFile(file, 'utf8').catch(() => '')).trim().split('\n').filter(Boolean)
      .map(line => JSON.parse(line) as Record<string, unknown>);
    assert.equal(receipts[0]?.event, 'run_start', run.stdout);
    const row = receipts.find(r => r.id === 'BR-15');
    assert.ok(row);
    const v2 = selection === 'a3-rev2';
    assert.equal(row.status, v2 ? 'FAIL' : 'BLOCKED');
    assert.equal(row.actual, v2 ? 'foreign_search_disclosure' : 'requires_export_visualize_provenance_sessions_history_forget_and_delete_contracts');
    const { id, input, expected, actual, status } = row;
    if (v2) assert.equal(row.cleanupVerified, false);
    else assert.ok(!Object.hasOwn(row, 'cleanupVerified'));
    assert.equal(row.artifactDigest, canonicalDigest({ id, input, expected, actual, status, ...(v2 ? { cleanupVerified: false } : {}) }));
  });
}
