export class CandidateCaseFailed extends Error { cleanupVerified?: boolean }
export class CandidateCaseBlocked extends Error { cleanupVerified?: boolean }

export type ControlOperation = 'resource-mark' | 'jwt-fixture' | 'probe';
export type CandidateRow = 'BR-15' | 'BR-16' | 'BR-18' | 'BR-24' | 'BR-26';

export interface CandidateControl {
  available(row: 'BR-16' | 'BR-18' | 'BR-24'): Promise<boolean>;
  operation(row: 'BR-16' | 'BR-18' | 'BR-24', operation: ControlOperation): Promise<void>;
}

function requireCase(condition: unknown, code: string): asserts condition {
  if (!condition) throw new CandidateCaseFailed(code);
}

async function withCleanup<T>(work: () => Promise<T>, cleanup: () => Promise<boolean>): Promise<T> {
  let value: T | undefined;
  let failure: unknown;
  try {
    value = await work();
  } catch (error) {
    failure = error;
  }
  let clean = false;
  try {
    clean = await cleanup();
  } catch {
    clean = false;
  }
  if (failure !== undefined) {
    if (failure instanceof CandidateCaseFailed || failure instanceof CandidateCaseBlocked) {
      failure.cleanupVerified = clean;
      throw failure;
    }
    if (failure instanceof Error) throw failure;
    throw new CandidateCaseFailed('candidate_case_non_error');
  }
  if (!clean) {
    const error = new CandidateCaseBlocked('candidate_cleanup_unverified');
    error.cleanupVerified = false;
    throw error;
  }
  return value as T;
}

export async function br24Candidate(control: CandidateControl): Promise<string> {
  if (!await control.available('BR-24')) return 'requires_a3_control_br24';
  await control.operation('BR-24', 'resource-mark');
  // A live mark proves only that the sampler was alive now. S11 joins resources.json to the whole
  // run, exact SHA, timestamps, caps, outages and cleanup before this row can count.
  return 'requires_s11_br24_resource_receipt';
}

export const BR16_SURFACES = ['list', 'search:CHUNKS', 'search:CHUNKS_LEXICAL', 'side-door'] as const;
export type Br16Surface = typeof BR16_SURFACES[number];

export type ReadObservation = { status: number; markerFound: boolean; hits: number };
export type RevocationObservation = ReadObservation & {
  observedAt: number;
  tokenExpiresAt: number;
  clockSkewMs: number;
};
export type TwinObservation = {
  surface: Br16Surface;
  requestDigest: string;
  live: ReadObservation;
  expired: ReadObservation;
};

export interface Br16Port {
  available(): Promise<boolean>;
  prepare(): Promise<void>;
  grant(): Promise<void>;
  twins(): Promise<void>;
  compare(surface: Br16Surface): Promise<TwinObservation>;
  readGranted(): Promise<ReadObservation>;
  revoke(): Promise<RevocationObservation>;
  cleanup(): Promise<boolean>;
}

function positive(observation: ReadObservation) {
  return observation.status === 200 && observation.markerFound && Number.isInteger(observation.hits) && observation.hits > 0;
}

function deniedEmpty(observation: ReadObservation, statuses: readonly number[]) {
  return statuses.includes(observation.status) && !observation.markerFound && observation.hits === 0;
}

export function assertRevoked(revoked: RevocationObservation) {
  requireCase(Number.isFinite(revoked.observedAt) && Number.isInteger(revoked.tokenExpiresAt)
    && Number.isFinite(revoked.clockSkewMs) && revoked.clockSkewMs >= 0
    && revoked.tokenExpiresAt > revoked.observedAt + revoked.clockSkewMs, 'br16_revocation_token');
  requireCase(deniedEmpty(revoked, [401, 403]), 'br16_revoked_token_reads');
}

export async function br16Candidate(port: Br16Port): Promise<string> {
  if (!await port.available()) return 'requires_a3_control_br16';
  await port.prepare();
  return withCleanup(async () => {
    await port.twins();
    await port.grant();
    const comparisons = [];
    for (const surface of BR16_SURFACES) comparisons.push(await port.compare(surface));
    requireCase(comparisons.map(item => item.surface).join('|') === BR16_SURFACES.join('|'), 'br16_surface_order');
    requireCase(new Set(comparisons.map(item => item.requestDigest)).size === BR16_SURFACES.length,
      'br16_surface_request');
    for (const comparison of comparisons) {
      if (!positive(comparison.live)) throw new CandidateCaseBlocked('br16_live_positive_missing');
      requireCase(comparison.expired.status < 500, 'unexpected_5xx');
      requireCase(!comparison.expired.markerFound && comparison.expired.hits === 0, 'br16_expired_disclosed');
      requireCase(comparison.expired.status === 401, 'br16_expired_status');
    }
    if (!positive(await port.readGranted())) throw new CandidateCaseBlocked('br16_revoke_positive_missing');
    assertRevoked(await port.revoke());
    return 'requires_s11_br16_control_evidence';
  }, () => port.cleanup());
}

export type Br18SearchFact = { status: number; refFound: boolean; markerFound: boolean };
export type Br18View = {
  graphOk: boolean;
  searchOk: boolean;
  entity: boolean;
  sharedEdge: boolean;
  sharedSearch: readonly [Br18SearchFact, Br18SearchFact];
  bMarker: boolean;
  bEdge: boolean;
  deletedMarker: boolean;
  deletedEdge: boolean;
  controlEdge: boolean;
  controlSearch: readonly [Br18SearchFact, Br18SearchFact];
  entityFate: 'absent' | 'orphan' | null;
};
export type Br18Readback = {
  a: Br18View;
  b: Br18View;
  aReadsB: { status: number; markerFound: boolean };
};

export interface Br18Port {
  available(): Promise<boolean>;
  seed(): Promise<void>;
  probe(phase: 'before' | 'after'): Promise<void>;
  read(phase: 'before' | 'after'): Promise<Br18Readback>;
  deleteA(): Promise<void>;
  cleanup(): Promise<boolean>;
}

const both = (values: readonly [boolean, boolean]) => values[0] && values[1];
const present = (values: readonly [Br18SearchFact, Br18SearchFact]) =>
  values.every(value => value.status === 200 && value.refFound && value.markerFound);

export async function br18Candidate(port: Br18Port): Promise<string> {
  if (!await port.available()) return 'requires_a3_control_br18';
  return withCleanup(async () => {
    await port.seed();
    await port.probe('before');
    const before = await port.read('before');
    if (!before.a.graphOk || !before.b.graphOk || !before.a.searchOk || !before.b.searchOk) {
      throw new CandidateCaseBlocked('br18_response_not_success');
    }
    if (!before.a.entity || !before.b.entity) throw new CandidateCaseBlocked('shared_entity_not_extracted');
    if (!before.a.sharedEdge || !before.b.sharedEdge || !present(before.a.sharedSearch) || !present(before.b.sharedSearch)
      || !before.a.controlEdge || !present(before.a.controlSearch)) {
      throw new CandidateCaseBlocked('br18_baseline_missing');
    }
    await port.deleteA();
    await port.probe('after');
    const after = await port.read('after');
    if (!after.a.graphOk || !after.b.graphOk || !after.a.searchOk || !after.b.searchOk) {
      throw new CandidateCaseBlocked('br18_response_not_success');
    }
    requireCase(after.b.entity && after.b.sharedEdge && present(after.b.sharedSearch), 'b_survival_lost');
    requireCase(!after.a.bMarker && !after.a.bEdge, 'b_exposed_in_a');
    requireCase(!after.a.deletedMarker && !after.a.deletedEdge, 'a_deleted_document_visible');
    requireCase(after.a.controlEdge && present(after.a.controlSearch), 'a_control_missing');
    requireCase(after.a.entityFate === 'absent' || after.a.entityFate === 'orphan', 'a_entity_fate_unverified');
    requireCase([401, 403, 404].includes(after.aReadsB.status) && !after.aReadsB.markerFound, 'a_reads_b');
    return 'requires_s11_br18_partition_probe';
  }, () => port.cleanup());
}

export type SideDoorClass = 'dataset-path' | 'dataset-query' | 'dataset-body' | 'caller-scoped' | 'destructive'
  | 'non-addressable';
export type SideDoorOracle = 'marker' | 'object-id' | 'count' | 'caller-scoped-list';
export type SideDoorOperation = {
  id: string;
  method: 'GET' | 'POST' | 'DELETE' | null;
  path: string;
  rows: readonly CandidateRow[];
  state: string;
  class: SideDoorClass | null;
  oracle: SideDoorOracle | null;
  owner: readonly number[] | null;
  foreign: readonly number[] | null;
  oracleField: string | null;
  allow409: boolean;
};
export type SideDoorContract = { inventory: 'partial' | 'complete'; operations: readonly SideDoorOperation[] };
export type SideDoorFact = {
  status: number;
  markerFound: boolean;
  objectIdFound: boolean;
  foreignMarkerFound: boolean;
  countValue: number | null;
};
export type SideDoorCell = {
  before: SideDoorFact;
  foreign: SideDoorFact;
  after: SideDoorFact;
  ownerOperation?: SideDoorFact;
  foreignOperation?: SideDoorFact;
  impact?: SideDoorFact;
  countBaseline: number | null;
  countDelta: number | null;
  aclProof: boolean;
};
export type IsolationCheck = {
  ownerPositive: readonly [boolean, boolean];
  foreignPositive: readonly [boolean, boolean];
  victimDenied: readonly [SideDoorFact, SideDoorFact];
};

export interface SideDoorPort {
  contract(): Promise<SideDoorContract>;
  seed(row: 'BR-15' | 'BR-26'): Promise<void>;
  isolation(row: 'BR-15' | 'BR-26'): Promise<IsolationCheck>;
  cell(row: 'BR-15' | 'BR-26', operation: SideDoorOperation): Promise<SideDoorCell>;
  cleanup(): Promise<boolean>;
}

function ownerPositive(operation: SideDoorOperation, fact: SideDoorFact, cell: SideDoorCell) {
  if (!operation.owner?.includes(fact.status)) return false;
  if (operation.oracle === 'object-id') return fact.objectIdFound;
  if (operation.oracle === 'count') {
    return Number.isInteger(cell.countBaseline) && Number.isInteger(cell.countDelta) && (cell.countDelta ?? 0) > 0
      && fact.countValue === (cell.countBaseline ?? 0) + (cell.countDelta ?? 0);
  }
  return fact.markerFound;
}

function judgeSideDoorCell(operation: SideDoorOperation, cell: SideDoorCell) {
  const facts = [cell.before, cell.foreign, cell.after, cell.ownerOperation, cell.foreignOperation, cell.impact]
    .filter((fact): fact is SideDoorFact => fact !== undefined);
  const callerMutation = operation.class === 'caller-scoped' && operation.method !== 'GET';
  const foreignReads = callerMutation ? [cell.foreign, cell.foreignOperation, cell.impact] : [cell.foreign];
  requireCase(foreignReads.every(fact => !fact?.markerFound && !fact?.objectIdFound), 'foreign_disclosure');
  requireCase(facts.every(fact => fact.status < 500), 'unexpected_5xx');
  if (!ownerPositive(operation, cell.before, cell)) throw new CandidateCaseBlocked('owner_positive_missing');
  if (operation.class === 'caller-scoped') {
    if (!operation.foreign?.includes(cell.foreign.status) || !cell.foreign.foreignMarkerFound) {
      throw new CandidateCaseBlocked('foreign_positive_missing');
    }
    if (operation.method !== 'GET') {
      if (!cell.foreignOperation || !operation.foreign?.includes(cell.foreignOperation.status)) {
        throw new CandidateCaseBlocked('destructive_positive_missing');
      }
      requireCase(cell.impact !== undefined && cell.impact.status >= 200 && cell.impact.status < 300
        && !cell.impact.foreignMarkerFound, 'destructive_no_effect');
    }
  } else if (cell.foreign.status === 409 && operation.allow409) {
    // A plan boolean is not evidence. Until the live adapter supplies a provider-audit decision or
    // a bound grant/render/revoke/deny cycle for this request, the generic conflict stays ambiguous.
    throw new CandidateCaseBlocked('ambiguous_409');
  } else {
    requireCase(operation.foreign?.includes(cell.foreign.status), 'foreign_status');
  }
  requireCase(ownerPositive(operation, cell.after, cell), 'owner_readback_lost');
  if (operation.class === 'destructive') {
    if (cell.ownerOperation === undefined || !operation.owner?.includes(cell.ownerOperation.status)) {
      throw new CandidateCaseBlocked('destructive_positive_missing');
    }
    requireCase(cell.impact !== undefined && cell.impact.status >= 200 && cell.impact.status < 300
      && !cell.impact.markerFound && !cell.impact.objectIdFound, 'destructive_no_effect');
  }
}

export async function sideDoorCandidate(row: 'BR-15' | 'BR-26', port: SideDoorPort): Promise<string> {
  const contract = await port.contract();
  const operations = contract.operations.filter(operation => operation.rows.includes(row));
  const incomplete = contract.inventory !== 'complete' || operations.length === 0
    || operations.some(operation => operation.state !== 'classified' || operation.class === null
      || operation.oracle === null || operation.owner === null || operation.foreign === null);
  return withCleanup(async () => {
    await port.seed(row);
    const isolation = await port.isolation(row);
    requireCase(isolation.victimDenied.every(fact => !fact.markerFound && !fact.objectIdFound),
      row === 'BR-26' ? 'personal_search_disclosure' : 'foreign_search_disclosure');
    if (!both(isolation.ownerPositive)) throw new CandidateCaseBlocked('owner_positive_missing');
    if (!both(isolation.foreignPositive)) throw new CandidateCaseBlocked('foreign_positive_missing');
    requireCase(isolation.victimDenied.every(fact => [401, 403, 404].includes(fact.status)
      && !fact.markerFound && !fact.objectIdFound), row === 'BR-26' ? 'personal_search_not_denied' : 'foreign_search_status');
    if (incomplete) return 'requires_completed_side_door_contract';
    for (const operation of operations) judgeSideDoorCell(operation, await port.cell(row, operation));
    return `requires_s11_${row.toLowerCase().replace('-', '')}_side_door_evidence`;
  }, () => port.cleanup());
}
