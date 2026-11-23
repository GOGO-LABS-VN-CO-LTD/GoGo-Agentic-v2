import assert from 'node:assert/strict';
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
    revoke: () => { calls.push('revoke'); return Promise.resolve(); },
    readRevoked: () => { calls.push('read-revoked'); return Promise.resolve(revoked()); },
    cleanup: () => { calls.push('cleanup'); return Promise.resolve(true); },
    ...change,
  };
  return { calls, port };
}

void test('BR-16 uses four distinct twin requests, immediate revocation and cleanup but records no PASS', async () => {
  const { calls, port } = br16Port();
  assert.equal(await br16Candidate(port), 'requires_s11_br16_control_evidence');
  assert.deepEqual(calls, ['prepare', 'twins', 'grant', ...BR16_SURFACES, 'read-granted', 'revoke', 'read-revoked', 'cleanup']);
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

void test('F-03 BR-16 cleanup never reports clean when revoke fails', async () => {
  const reader = { id: '00000000-0000-4000-8000-000000000001', token: 'header.payload.signature' };
  const dataset = { id: '00000000-0000-4000-8000-000000000002', owner: reader, name: 'personal' };
  const run = {
    env: { runId: 'brain-real-1-1', searchMs: 100 }, get: () => dataset,
    provider: { secrets: [], permission: () => Promise.reject(new Error('revoke failed')) },
  };
  const adapter = new LiveBr16(run as never, { available: () => Promise.resolve(true), operation: () => Promise.resolve() });
  const state = adapter as unknown as { reader: typeof reader; granted: boolean };
  state.reader = reader;
  state.granted = true;
  assert.equal(await adapter.cleanup(), false);
});

void test('F-04 BR-16 rejects a revoke readback after the live token expiry plus clock skew', async () => {
  const { port } = br16Port({
    readRevoked: () => Promise.resolve({ ...empty(401), observedAt: 1_000_000, tokenExpiresAt: 1_001_000,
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
  const state = adapter as unknown as { manifest: typeof manifest; a: typeof a; b: typeof b; docs: unknown[] };
  state.manifest = manifest;
  state.a = a;
  state.b = b;
  state.docs = [{}];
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
  assert.ok(after.a.entityFate === 'absent' || after.a.entityFate === 'orphan');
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
    phase, principal, method, path: '/api/v1/search/history', marker: principal + '-marker', objectId: principal + '-object',
    foreignMarker: 'foreign-marker', countField: null,
  });
  const cell = { opId: operation.id, countBaseline: null, countDelta: null,
    requests: [request('before', 'owner', 'GET'), request('foreign', 'foreign', 'GET'),
      request('foreign-operation', 'foreign', 'DELETE'), request('impact', 'foreign', 'GET'),
      request('after', 'owner', 'GET')] };
  assert.doesNotThrow(() => (adapter as unknown as {
    validatePlanCell(op: SideDoorOperation, value: unknown): void;
  }).validatePlanCell(operation, cell));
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
