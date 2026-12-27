import assert from 'node:assert/strict';
import { test } from 'node:test';
import { lineageObservation } from '../../src/context/artifacts.ts';
import { provenanceManifest } from '../../src/context/collection.ts';
import type { Collected } from '../../src/context/collection.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import { DomainDenial } from '../../src/contracts/scope.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { readClaimedScheduleEvidence } from '../../src/persistence/telegram-planning-schedule.ts';
import { telegramIntakeBrain } from '../../src/planning/telegram-intake-evidence.ts';
import { gogo, owner, session } from '../contracts/fixtures.ts';

// TGP-P1b I6c-2 (#574, tgp1b-i6c2-schedule.md §1): the attester's schedule evidence from 0132 metadata only. The turn
// order (direct input, then files by path) is not the critique's evidenceId order, and the files expire at different
// times: the result is the evidenceId-sorted evidence, the canonical digest of the provenance manifest PlanCritic hashes
// over the same sorted items, and the minimum freshUntil, never the turn-order digest.
const worker = createTrustedAdapter(() => ({ ...session(owner, gogo, 'service'), channel: 'worker' }))(null);
const claim = { attemptId: 'attempt-1', planId: 'plan-1', grantId: 'grant-1' };
const hex = (seed: string) => seed.repeat(64).slice(0, 64);
const later = '2999-03-01T00:00:00.000Z';
const earlier = '2999-02-01T00:00:00.000Z';

function lineage(brain: string, evidenceId: string, digest: string, origin: { sourceRevision: string },
  expires: string) {
  const source = { version: 1, scope: gogo, brainId: brain, sourceId: evidenceId, sourceRevision: origin.sourceRevision, digest,
    aclRevision: 1, collectorPrincipalId: 'collector', observedAt: '2026-01-01T00:00:00Z' };
  return [{ body: { version: 1, scope: gogo, brainId: brain, documentId: evidenceId, digest, classification: 'private', source,
    freshUntil: '2999-12-01T00:00:00Z' }, document_revision: 1, acl_revision: 1, expires_at: expires, source_digest: digest }];
}

function facts(order: 'turn' | 'sorted' = 'turn') {
  const input = { scope: gogo, brain: telegramIntakeBrain, ref: { evidenceId: 'zz-goal', revision: 1, digest: hex('a') } };
  const inputOrigin = { kind: 'input', locator: 'zz-goal', sourceRevision: 'zz-goal:1' };
  const file = (evidenceId: string, seed: string, expires: string) => {
    const evidence = { scope: gogo, brain: 'repo-brain', ref: { evidenceId, revision: 1, digest: hex(seed) } };
    const origin = { kind: 'file', locator: `src/${evidenceId}.ts`, repositoryId: '101', installationId: '202', sourceRevision: 'c'.repeat(40) };
    return { evidence, origin, rows: lineage('repo-brain', evidenceId, hex(seed), origin, expires) };
  };
  const files = [file('tgp-file-b', 'b', later), file('tgp-file-a', 'c', earlier)];
  return { input, direct: { evidence: { brain: input.brain, ref: input.ref }, origin: inputOrigin,
    rows: lineage(input.brain, input.ref.evidenceId, input.ref.digest, inputOrigin, later) },
  files: order === 'turn' ? files : [...files].reverse() };
}

const sql = (value: unknown): Sql => ({ query: () => Promise.resolve({ rows: [{ facts: value }], rowCount: 1 }) });
const denied = (code: string) => (error: unknown) => error instanceof DomainDenial && error.message === code;

void test('I6c-2 schedule evidence equals the sorted export manifest whatever the turn order', async () => {
  const raw = facts();
  const turnOrder = [raw.input, ...raw.files.map(file => file.evidence)].map(item => item.ref.evidenceId);
  assert.notDeepEqual(turnOrder, [...turnOrder].sort());
  const result = await readClaimedScheduleEvidence(sql(raw), worker, claim, 'challenger', Date.parse('2026-06-01T00:00:00Z'));
  // What the export path hashes: each collected item's lineage projection, sorted by evidenceId, then provenanceManifest.
  const ownershipRoot = { version: 1 as const, kind: 'organization' as const, organizationId: gogo.organizationId };
  const collected = (item: typeof raw.input, origin: typeof raw.direct.origin, rows: typeof raw.direct.rows): Collected => {
    const parsed = rows.map(row => ({ ...row, expires_at: new Date(row.expires_at) }));
    const observation = lineageObservation({ evidence: item, origin } as never, parsed as never);
    return { ref: item.ref, bytes: new Uint8Array(), provenance: { ...observation, ref: item.ref, ownershipRoot, brain: item.brain } };
  };
  const items = [collected(raw.input, raw.direct.origin, raw.direct.rows),
    ...raw.files.map(file => collected(file.evidence, file.origin, file.rows))]
    .sort((a, b) => a.ref.evidenceId < b.ref.evidenceId ? -1 : 1);
  const manifest = provenanceManifest(items);
  assert.deepEqual(result.evidence.map(item => item.ref.evidenceId), ['tgp-file-a', 'tgp-file-b', 'zz-goal']);
  assert.equal(result.manifestDigest, canonicalDigest(manifest));
  assert.notEqual(result.manifestDigest, canonicalDigest(provenanceManifest([items[2]!, items[1]!, items[0]!])));
  assert.equal(result.freshUntil, earlier);
  // The file order the definer returns does not change the result.
  const reversed = await readClaimedScheduleEvidence(sql(facts('sorted')), worker, claim, 'challenger', Date.parse('2026-06-01T00:00:00Z'));
  assert.deepEqual(reversed, result);
});

void test('I6c-2 schedule evidence denies a definer denial, an expired item, a foreign direct input and duplicate refs', async () => {
  const now = Date.parse('2026-06-01T00:00:00Z');
  await assert.rejects(readClaimedScheduleEvidence(sql({ denied: 'export_grant' }), worker, claim, 'challenger', now),
    denied('claimed_schedule_export_grant'));
  await assert.rejects(readClaimedScheduleEvidence(sql(null), worker, claim, 'challenger', now), denied('claimed_schedule_facts_invalid'));
  await assert.rejects(readClaimedScheduleEvidence(sql(facts()), worker, claim, 'challenger', Date.parse(earlier) + 1),
    denied('claimed_schedule_expired'));
  const foreign = facts();
  await assert.rejects(readClaimedScheduleEvidence(sql({ ...foreign, input: { ...foreign.input, brain: 'repo-brain' } }), worker, claim,
    'challenger', now), denied('claimed_schedule_direct_input'));
  const swapped = facts();
  await assert.rejects(readClaimedScheduleEvidence(sql({ ...swapped, direct: { ...swapped.direct, evidence: { ...swapped.direct.evidence,
    ref: { ...swapped.direct.evidence.ref, digest: hex('f') } } } }), worker, claim, 'challenger', now), denied('claimed_schedule_direct_input'));
  const duplicate = facts();
  await assert.rejects(readClaimedScheduleEvidence(sql({ ...duplicate, files: [duplicate.files[0], duplicate.files[0]] }), worker, claim,
    'challenger', now), denied('claimed_schedule_refs'));
});

// PG-A 52089943790: the attester parked `claimed_attester_provenance` because the case moved lineage expiries after the
// candidate was synthesized. The projection is the export's, item for item; the provenance digest carries the lineage's
// minimum expiry, so the same rows read before and after an expiry change are different items (a changed source).
void test('I6c-2 schedule items equal the synthesis items for the same lineage, and differ after a lineage expiry change', async () => {
  const now = Date.parse('2026-06-01T00:00:00Z');
  const synthesis = await readClaimedScheduleEvidence(sql(facts()), worker, claim, 'synthesis', now);
  const schedule = await readClaimedScheduleEvidence(sql(facts('sorted')), worker, claim, 'challenger', now);
  assert.deepEqual(schedule.manifest.map(item => canonicalDigest(item)), synthesis.manifest.map(item => canonicalDigest(item)));
  const moved = facts();
  moved.files[1]!.rows[0]!.expires_at = '2999-01-01T00:00:00.000Z';
  const after = await readClaimedScheduleEvidence(sql(moved), worker, claim, 'challenger', now);
  const entries = new Set(after.manifest.map(item => canonicalDigest(item)));
  assert.deepEqual(synthesis.manifest.filter(item => !entries.has(canonicalDigest(item))).map(item => item.ref.evidenceId), ['tgp-file-a']);
});
