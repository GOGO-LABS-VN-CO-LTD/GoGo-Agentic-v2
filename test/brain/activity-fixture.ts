import assert from 'node:assert/strict';
import { MockActivityEnvironment } from '@temporalio/testing';
import { BrainTurnOutcomeSchema, createBrainTurns } from '../../src/brain/activity.ts';
import type { BrainSnapshot, BrainTurn, BrainTurnOutcome, BrainTurns, ExecutionBinding } from '../../src/brain/activity.ts';
import type { Binding, BrainAdapter, Candidate, CredentialProvider } from '../../src/brain/adapter.ts';
import type { RegisteredSource } from '../../src/brain/call.ts';
import type { CapabilityManifest } from '../../src/brain/port.ts';
import { ArtifactEvidenceReader } from '../../src/context/artifacts.ts';
import { LegacyContextCollectorFixture as ContextCollector } from '../fixtures/legacy-ingress.ts';
import { registeredEvidence } from '../../src/context/collection.ts';
import type { EvidenceBinding, ScopedEvidence } from '../../src/context/collection.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { Capability, Grant } from '../../src/contracts/expansion.ts';
import type { GoalPath, Subject } from '../../src/contracts/scope.ts';
import type { ConnectionBroker, Sql } from '../../src/persistence/postgres.ts';
import { epoch, gogo, organization, owner, worker } from '../contracts/fixtures.ts';
import type { BrainPorts } from '../../src/reasoning/root.ts';
import { ScriptedAdapter } from './scripted.ts';

export const time = Date.parse('2026-01-02T00:00:00Z');
const at = '2026-01-01T00:00:00Z';
const expiry = '2026-01-03T00:00:00Z';
export const goal = { scope: gogo, goalId: 'goal-1' };
export const purpose = 'reason-read';
export const brain = 'brain-1';
export const otherBrain = 'brain-2';
export const searchText = 'frozen brain query canary';
export const secret = 'scoped-secret-canary';
export const manifest: CapabilityManifest = {
  version: 1, generation: 2, provider: 'scripted', adapterVersion: '1', apiVersion: '1',
  restrictedSearch: true, principalCredential: true, opaqueDatasetId: true, provenance: true,
  operations: ['retrieve'], retrievalOnlyModes: ['citations'],
};
const datasets = { [brain]: 'd9edaaf2-51c0-490a-aef9-720e87fb6fe0', [otherBrain]: '7f3c1a52-4c55-4f0e-9d62-1b0f7a4c2e11' };
export const binding: Binding = {
  callerScope: gogo, brainScope: gogo, brain, endpoint: 'https://provider.example/path',
  dataset: { kind: 'opaque_id', id: datasets[brain] }, manifest,
  limits: { deadlineMs: 1000, attempts: 1, queryBytes: 1024, responseBytes: 16_384 },
};
export const workflowId = 'goal-' + 'f'.repeat(64);
export const runId = '50acd9c5-395e-46d0-b82d-f729ca9356eb';
export const success = (candidates: unknown[]) => ({ kind: 'ok', complete: true, manifest, usage: { status: 'known', units: 1 }, candidates });

const authenticate = (target: GoalPath, subject: Subject) => createTrustedAdapter(() => ({
  version: 1, channel: 'worker', selectedPrincipal: { version: 1, subject, scope: target.scope, role: 'service' },
  authenticatedActorId: subject.actorId, boundScope: target.scope, scopeEpoch: epoch, sessionId: 'brain-activity',
}))(undefined);

// One registered artifact in a Brain partition. The bytes are whatever the
// provider stored, including instructions aimed at the agent.
function registered(brainId: string, evidenceId: string, text: string) {
  const bytes = Buffer.from(text);
  const ref = { evidenceId, revision: 1, digest: sha256(bytes) };
  const evidence: ScopedEvidence = { scope: gogo, brain: brainId, ref };
  const origin = { kind: 'source', locator: `${evidenceId}.example`, sourceRevision: 'source-r1' } as const;
  const document = {
    version: 1 as const, scope: gogo, brainId, documentId: `document-${evidenceId}`, digest: ref.digest,
    classification: 'internal' as const, freshUntil: expiry,
    source: {
      version: 1 as const, scope: gogo, brainId, sourceId: `source-${evidenceId}`, sourceRevision: origin.sourceRevision,
      aclRevision: 1, collectorPrincipalId: 'collector-1', digest: ref.digest, observedAt: at,
    },
  };
  const lineage = [{ scope: gogo, brain: brainId, documentId: document.documentId, documentRevision: 1, documentAclRevision: 1,
    documentDigest: ref.digest, sourceId: document.source.sourceId, sourceRevision: origin.sourceRevision, sourceAclRevision: 1,
    sourceDigest: ref.digest }];
  const source: RegisteredSource = {
    evidence, locatorDigest: sha256(`locator:${brainId}:${evidenceId}`), use: 'factual_evidence',
    provenanceDigest: canonicalDigest({
      origin, collector: document.source.collectorPrincipalId, collectedAt: at, freshUntil: new Date(expiry).toISOString(),
      contentDigest: ref.digest, corpusRevision: canonicalDigest(lineage),
      brainAclRevision: canonicalDigest(lineage.map(({ scope, brain, sourceId, sourceAclRevision, documentId, documentAclRevision }) =>
        ({ scope, brain, sourceId, sourceAclRevision, documentId, documentAclRevision }))),
      lineage, ref, ownershipRoot: organization, brain: brainId,
    }),
  };
  const candidate: Candidate = {
    locatorDigest: source.locatorDigest, sourceRevision: origin.sourceRevision,
    span: { start: 0, end: bytes.byteLength, digest: sha256(bytes) },
  };
  const entry: EvidenceBinding = { path: goal, evidence, origin, adapterId: 'artifact-reader', export: null, read: null };
  return { bytes, ref, evidence, document, source, candidate, entry };
}

export function brainWorld(text = 'Committed revision proof.') {
  // Partition A: the snapshot's artifact plus a second registered source that is not frozen.
  const main = registered(brain, 'artifact', text);
  const extra = registered(brain, 'artifact-2', 'Second registered source.');
  // Partition B: another Brain.
  const other = registered(otherBrain, 'artifact-b', 'Other partition source.');
  const all = [main, extra, other];
  const partition = (item: typeof main): BrainSnapshot[number] => ({ brain: item.evidence.brain, brainScope: gogo, purpose,
    search: { text: searchText, mode: 'citations', limit: 8 }, refs: [item.evidence] });
  // Live state read on every resolver and policy call.
  const state = {
    now: time, active: true, workflowId, revoked: false,
    assignments: new Map<string, Subject>(), granted: new Set<string>([worker.principalId]), deniedBrains: new Set<string>(),
    resolves: [] as ExecutionBinding[], authorizations: [] as string[], requests: [] as unknown[], routes: 0, credentials: 0,
    activation: true, attempts: 1, reads: 0, verifiers: new Set<unknown>(), records: [] as BrainTurnOutcome[],
    recordFails: false, resolverFails: 0, policyFails: false, onRoutes: () => {},
    // The resolver's answer; a test can return another Goal or participant.
    execution: (execution: ExecutionBinding): unknown => ({ path: execution.path, participantId: execution.participantId,
      taskId: 'task-1', runId: 'run-1' }),
    snapshot: [partition(main)] as BrainSnapshot,
    reply: (request: Parameters<BrainAdapter['search']>[0]): unknown =>
      success([request.datasetId === datasets[otherBrain] ? other.candidate : main.candidate]),
  };
  const adapter = new ScriptedAdapter(manifest, request => state.reply(request));
  const grant = { grantId: 'brain-grant', revision: 1, revokeEpoch: 2 };
  const byKey = new Map(all.map(item => [`${item.evidence.brain}/${item.ref.evidenceId}`, item]));
  const broker: Pick<ConnectionBroker, 'run'> = {
    run(_context, request, work) {
      assert.deepEqual(request, { purpose, action: 'read' });
      const sql: Sql = { query(statement, parameters) {
        if (statement.includes('v2.binding')) return Promise.resolve({ rows: [{ allowed: true }], rowCount: 1 });
        if (statement.includes('v2.evidence_grant')) return Promise.resolve({ rows: [{ allowed: true }], rowCount: 1 });
        if (statement.includes('v2.context_source_digest')) {
          const item = byKey.get(`${String(parameters?.[1])}/${String(parameters?.[2])}`) ?? assert.fail('unknown artifact');
          return Promise.resolve({ rowCount: 1, rows: [{ body: item.document, document_revision: '1', acl_revision: '1',
            expires_at: new Date(expiry), source_digest: item.ref.digest }] });
        }
        assert.match(statement, /SELECT key_id, ciphertext FROM v2.artifacts/);
        return Promise.resolve({ rows: [{ key_id: 'key-1', ciphertext: Buffer.from('ciphertext') }], rowCount: 1 });
      } };
      return work(sql);
    },
  };
  const resolve = registeredEvidence(all.map(item => ({ binding: item.entry,
    reader: new ArtifactEvidenceReader((_key, _ciphertext, bound) => {
      state.reads++;
      return Promise.resolve(byKey.get(`${bound.brainId}/${bound.reference.evidenceId}`)?.bytes ?? Buffer.alloc(0));
    }) })));
  const collector = new ContextCollector(broker, { read: purpose, export: 'reason-export' }, resolve, () => undefined, () => state.now);
  const credentials: CredentialProvider = context => {
    state.credentials++;
    return Promise.resolve({ kind: 'principal', principalId: context.principal.subject.principalId, secret });
  };
  // The live ports, also used by the production composition root in test/brain/composition-root.test.ts.
  const ports: BrainPorts = {
    executions: { resolve(execution) {
      state.resolves.push(execution);
      if (state.resolverFails > 0) {
        state.resolverFails--;
        return Promise.reject(new Error('resolver_outage'));
      }
      const subject = state.assignments.get(execution.participantId);
      // The resolver trusts the platform's Activity identity, never the caller.
      if (!state.active || !subject || execution.temporal.workflowId !== state.workflowId) return Promise.resolve(undefined);
      return Promise.resolve({
        context: authenticate(execution.path, subject), execution: state.execution(execution),
        recordScopeDenial: () => assert.fail('unexpected scope denial'),
      });
    } },
    policy(context, _execution, request) {
      const principal = context.principal.subject.principalId;
      state.authorizations.push(principal);
      state.requests.push({ brain: request.brain, brainScope: request.brainScope, operation: request.operation, purpose: request.purpose });
      if (state.policyFails) return Promise.reject(new Error('policy_outage'));
      if (!state.granted.has(principal) || state.deniedBrains.has(request.brain)) return Promise.resolve(undefined);
      const capability: Capability = { version: 1, capabilityId: 'brain-read', action: 'read', purpose: request.purpose,
        resource: { scope: request.brainScope, kind: 'brain', resourceId: request.brain }, exportAllowed: false };
      const issued: Grant = { version: 1, kind: 'direct', ...grant, grantee: context.principal.subject,
        granteeScope: context.principal.scope, capability, policyVersion: 'policy-1', issuedAt: at, expiresAt: expiry,
        grantor: owner, delegationAllowed: false };
      return Promise.resolve({
        admission: { generation: manifest.generation, grantEpoch: grant.revokeEpoch,
          sources: all.filter(item => item.evidence.brain === request.brain).map(item => item.source), grant, capability },
        grants: { version: 1, policyVersion: 'policy-1', now: at, denyWatermark: 2, replayedDenyWatermark: 2,
          grants: [issued], revokedGrantIds: state.revoked ? [grant.grantId] : [] },
      });
    },
    snapshots: {
      resolve: () => Promise.resolve(state.snapshot),
      derived: ref => ref.brain === brain || ref.brain === otherBrain,
    },
    credentials,
    routes(_minted, _resolveBound, verify) {
      state.routes++;
      state.verifiers.add(verify);
      state.onRoutes();
      if (!state.activation) return Promise.reject(new Error('activation_unavailable'));
      const limits = { ...binding.limits, attempts: state.attempts };
      return Promise.resolve([
        { binding: { ...binding, limits }, adapter },
        { binding: { ...binding, brain: otherBrain, dataset: { kind: 'opaque_id', id: datasets[otherBrain] }, limits }, adapter },
      ]);
    },
  };
  const turns: BrainTurns = createBrainTurns({
    ...ports, collector,
    record(_binding, outcome) {
      if (state.recordFails) return Promise.reject(new Error('audit_unavailable'));
      state.records.push(outcome);
      return Promise.resolve();
    },
    now: () => state.now,
  });
  // Run one Brain turn as a Temporal Activity execution.
  const run = (turn: Partial<BrainTurn> & { participant?: Subject } = {}, info: { activityId?: string; attempt?: number } = {}) => {
    const { participant, ...rest } = turn;
    const full: BrainTurn = { path: goal, role: 'investigator', critiqueRequestDigest: null, deliveryAttemptId: 'attempt-1',
      evidence: [main.evidence], ...rest };
    const participantId = full.critiqueRequestDigest ? `critic:${full.critiqueRequestDigest}` : `builder:${full.role}`;
    if (participant) state.assignments.set(participantId, participant);
    return new MockActivityEnvironment({ workflowExecution: { workflowId, runId }, activityId: info.activityId ?? '1',
      attempt: info.attempt ?? 1 }).run(turns, full, new AbortController().signal).then(value => BrainTurnOutcomeSchema.parse(value));
  };
  return { ports, adapter, bytes: main.bytes, candidate: main.candidate, collector, credentials, evidence: main.evidence,
    extra, other, partition, run, snapshot: state.snapshot, source: main.source, state, turns, main, datasets };
}
