import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import {
  BR16_SURFACES, CandidateCaseBlocked, CandidateCaseFailed, br16Candidate, br18Candidate, br24Candidate,
  sideDoorCandidate,
} from '../brain-real/a3-candidate.ts';
import { ControlOps } from '../brain-real/a3-live.ts';
import type {
  Br16Port, Br18Port, Br18Readback, ReadObservation, SideDoorCell, SideDoorContract, SideDoorFact, SideDoorPort,
} from '../brain-real/a3-candidate.ts';

const positive = (): ReadObservation => ({ status: 200, markerFound: true, hits: 1 });
const empty = (status = 401): ReadObservation => ({ status, markerFound: false, hits: 0 });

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
    readRevoked: () => { calls.push('read-revoked'); return Promise.resolve(empty(403)); },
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

const view = (change: Partial<Br18Readback['a']> = {}): Br18Readback['a'] => ({
  graphOk: true, entity: true, sharedEdge: true, sharedSearch: [true, true], bMarker: false,
  bEdge: false, deletedMarker: false, deletedEdge: false, controlEdge: true, controlSearch: [true, true], ...change,
});

function br18Port(afterB: Partial<Br18Readback['b']> = {}) {
  const calls: string[] = [];
  const port: Br18Port = {
    available: () => Promise.resolve(true),
    seed: () => { calls.push('seed'); return Promise.resolve(); },
    probe: phase => { calls.push(`probe:${phase}`); return Promise.resolve(); },
    read: phase => {
      calls.push(`read:${phase}`);
      return Promise.resolve({
        a: view(),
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
  const { calls, port } = br18Port({ sharedEdge: false, sharedSearch: [false, false] });
  await assert.rejects(br18Candidate(port), (error: unknown) =>
    error instanceof CandidateCaseFailed && error.message === 'b_survival_lost');
  assert.equal(calls.at(-1), 'cleanup');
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
