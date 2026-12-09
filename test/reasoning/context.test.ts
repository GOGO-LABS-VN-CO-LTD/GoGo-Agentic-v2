import { LegacyContextCollectorFixture as ContextCollector } from '../fixtures/legacy-ingress.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { realpath, mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { ZodError } from 'zod';
import { makeSnapshot } from '../../src/launcher/snapshot.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import { decide, PolicyRequestSchema } from '../../src/contracts/policy.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { v1PromptVectors } from '../contracts/v1-question-vectors.ts';
import { authorizeClarification, contextUnknowns, resolveQuestion, SafeQuestion, verifyClaims } from '../../src/context/assessment.ts';
import { provisionGoalArtifact, registerGoalArtifact } from '../../src/context/artifacts.ts';
import { ContextCollector as PolicyContextCollector, EvidenceFailure, provenanceManifest, registeredEvidence } from '../../src/context/collection.ts';
import type { Collected, DenialReceipt, EvidenceBinding, EvidenceReader, Origin, SourceObservation } from '../../src/context/collection.ts';
import { precedingForPrompt } from '../../src/reasoning/prompt.ts';
import { Checkpoint, checkpointRef } from '../../src/reasoning/store.ts';
import { snapshotFiles } from '../../src/launcher/snapshot.ts';
import { PolicyDenied } from '../../src/persistence/policy.ts';
import type { ConnectionBroker } from '../../src/persistence/postgres.ts';
import { EMPTY_SCRATCH, evaluate, Outcome } from '../../src/reasoning/graph.ts';
import { epoch, gogo, personal, productB, worker } from '../contracts/fixtures.ts';
import { fixtureToken } from '../integration/fixtures/g5-token.ts';

const head = 'a'.repeat(40);
const base = 'b'.repeat(40);
const at = '2026-11-19T00:00:00Z';
const next = '2026-11-20T00:00:00Z';
const now = Date.parse('2026-11-19T12:00:00Z');
const path = { scope: gogo, goalId: 'context-goal' };
const bPath = { ...path, scope: productB };
const signal = new AbortController().signal;
const authenticate = (target: GoalPath, subject = worker) => createTrustedAdapter(() => ({
  version: 1, channel: 'worker', selectedPrincipal: { version: 1, subject, scope: target.scope, role: 'service' },
  authenticatedActorId: subject.actorId, boundScope: target.scope, scopeEpoch: epoch, sessionId: 'context-worker',
}))(undefined);
const context = authenticate(path);
const file: Origin = { kind: 'file', repositoryId: 'github-id-1', installationId: 'installation-1',
  sourceRevision: head, locator: 'README.md' };

void test('Goal artifact provisioning and registration reject invalid bindings before I/O', async t => {
  const bytes = Buffer.from('Goal evidence');
  const evidence = { scope: gogo, brain: 'brain', ref: { evidenceId: 'artifact', revision: 1, digest: sha256(bytes) } };
  const pool = { connect: () => assert.fail('unexpected provisioning connection'), end: () => Promise.resolve() };
  const encryption = { seal: () => assert.fail('unexpected artifact seal') };
  const sql = { query: () => assert.fail('unexpected registration query') };
  const callers = {
    provisionGoalArtifact: (item: typeof evidence, origin: Origin) =>
      provisionGoalArtifact(pool, encryption, { path, evidence: item, origin, keyId: 'key', bytes, documents: [] }),
    registerGoalArtifact: (item: typeof evidence, origin: Origin) => registerGoalArtifact(sql, path, item, origin),
  };
  for (const [caller, invoke] of Object.entries(callers)) {
    await t.test(`${caller} rejects evidence from another product`, async () => {
      await assert.rejects(invoke({ ...evidence, scope: productB }, file), { code: 'evidence_denied' });
    });
    await t.test(`${caller} rejects a branch name in a file origin`, async () => {
      await assert.rejects(invoke(evidence, { ...file, sourceRevision: 'develop' }), error => error instanceof ZodError);
    });
  }
});

function fixture(origin: Origin = file, bytes = Buffer.from('Revision proof. REF_PRIVATE_CANARY'), target = path) {
  const ref = { evidenceId: 'artifact', revision: 1, digest: sha256(bytes) };
  const evidence = { scope: target.scope, brain: 'brain', ref };
  const binding: EvidenceBinding = { path: target, evidence, origin, adapterId: 'fixture', read: null, export: null };
  const lineage = [{ scope: target.scope, brain: evidence.brain, documentId: 'private-document', documentRevision: 1,
    documentAclRevision: 1, sourceId: 'private-source', sourceRevision: origin.sourceRevision, sourceAclRevision: 1,
    documentDigest: ref.digest, sourceDigest: ref.digest }];
  const observation: SourceObservation = { origin, collector: 'collector-private-canary', collectedAt: at, freshUntil: next,
    corpusRevision: 'corpus-1', brainAclRevision: canonicalDigest(lineage), lineage, contentDigest: ref.digest };
  const state = { reads: 0, observed: observation, bytes, allowed: true, fail: false, attempts: 0 };
  const reader: EvidenceReader = {
    observe: () => Promise.resolve(state.observed),
    read: () => { state.reads++; return Promise.resolve(state.bytes); },
  };
  const receipts: DenialReceipt[] = [];
  const broker: Pick<ConnectionBroker, 'run'> = {
    run(_subject, _request, work) {
      state.attempts++;
      if (state.fail) throw new Error('private policy exception');
      return work({ query: () => Promise.resolve({ rows: [{ allowed: state.allowed }], rowCount: 1 }) });
    },
  };
  function collector(entries = [{ binding, reader }]) {
    return new ContextCollector(broker, { read: 'reason-read', export: 'reason-export' }, registeredEvidence(entries),
      receipt => receipts.push(receipt), () => now);
  }
  return { binding, evidence, observation, reader, receipts, state, collector, broker };
}

const itemsOnly = (items: readonly Collected[]) => items;
const failSink = () => assert.fail('unverified evidence reached the sink');

void test('Citation recovery verifies the artifact only after connector authorization', async () => {
  const f = fixture({ ...file, connectorId: 'recovery-connector' });
  let connectorAllowed = true;
  let verifications = 0;
  const api = new PolicyContextCollector(f.broker, { read: 'verify', export: 'verify' }, () => Promise.resolve({
    binding: f.binding, reader: f.reader, verifyBeforeCollection: () => { verifications++; return Promise.resolve(true); },
  }), receipt => f.receipts.push(receipt), {
    grant: () => Promise.resolve(undefined),
    gate: {
      authorize: () => assert.fail('expected a transaction-bound policy check'),
      authorizeIn: (_sql, caller, input, binding) => {
        const request = PolicyRequestSchema.parse(input);
        if (request.operation === 'connector.read' && !connectorAllowed) throw new PolicyDenied('revoked-connector');
        return Promise.resolve({ ...decide(caller, request, undefined, binding), outcome: 'allow', code: 'allow',
          epoch: { version: 1, scopeEpoch: epoch, denyWatermark: 0, denyHead: '0'.repeat(64),
            rolePolicyDigest: '0'.repeat(64), environmentId: 'context-fixture' } });
      },
    },
  }, () => Promise.resolve(true), () => now, () => Promise.resolve([]));
  assert.equal((await api.use(context, path, [f.evidence], 'citation', signal, itemsOnly)).length, 1);
  connectorAllowed = false;
  await assert.rejects(api.use(context, path, [f.evidence], 'citation', signal, failSink), { code: 'evidence_denied' });
  await assert.rejects(api.use(context, path, [f.evidence], 'export', signal, failSink), { code: 'evidence_denied' });
  assert.equal(verifications, 1);
  assert.equal(f.state.reads, 1);
});

void test('V1 #12 authorized file survives repo transfer only under a registered installation and immutable repo ID', async () => {
  const { binding, evidence, state, collector } = fixture();
  const api = collector();
  assert.equal((await api.use(context, path, [evidence], 'selection', signal, itemsOnly))[0]?.provenance.origin.repositoryId,
    'github-id-1');
  const transfer = { ...file, installationId: 'new-installation' };
  state.observed = { ...state.observed, origin: transfer };
  await assert.rejects(api.use(context, path, [evidence], 'assembly', signal, failSink), /wrong_repository/);
  const registeredTransfer = collector([{ binding: { ...binding, origin: transfer }, reader: {
    observe: () => Promise.resolve(state.observed), read: () => Promise.resolve(state.bytes),
  } }]);
  assert.equal((await registeredTransfer.use(context, path, [evidence], 'assembly', signal, itemsOnly)).length, 1);
  state.observed = { ...state.observed, origin: { ...transfer, repositoryId: 'new-impostor-id' } };
  await assert.rejects(registeredTransfer.use(context, path, [evidence], 'citation', signal, failSink), /wrong_repository/);
});

void test('current CI requires exact PR head, base, run ID and attempt', async () => {
  const ci: Origin = { kind: 'ci', repositoryId: 'repo', installationId: 'install', sourceRevision: 'report-1', locator: 'ci/7',
    pullRequest: 9, head, base, runId: '7', runAttempt: 3, runHead: head, runBase: base };
  const { evidence, state, collector } = fixture(ci);
  const api = collector();
  await api.use(context, path, [evidence], 'assembly', signal, itemsOnly);
  for (const change of [{ head: base }, { base: head }, { runId: '8' }, { runAttempt: 2 }, { runBase: head }, { runHead: base }]) {
    state.observed = { ...state.observed, origin: { ...ci, ...change } };
    await assert.rejects(api.use(context, path, [evidence], 'export', signal, failSink), /stale_ci/);
  }
  state.observed = { ...state.observed, origin: ci, freshUntil: at };
  await assert.rejects(api.use(context, path, [evidence], 'citation', signal, failSink), /stale_evidence/);
});

void test('file movement during a read retries once and records safe uncertainty', async () => {
  const f = fixture();
  let observed = 0;
  const api = f.collector([{ binding: f.binding, reader: {
    ...f.reader, observe: () => Promise.resolve({ ...f.observation, corpusRevision: 'epoch-' + ++observed }),
  } }]);
  await assert.rejects(api.use(context, path, [f.evidence], 'assembly', signal, failSink), /source_changed/);
  assert.equal(f.state.reads, 2);
  assert.deepEqual(f.receipts, [{ stage: 'assembly', code: 'source_changed', attempts: 2,
    requestDigest: canonicalDigest({ path, refs: [f.evidence], subject: context.principal.subject }), disposition: 'reinvestigate' }]);
});

void test('hash mismatch and invented references never pass collection, snapshot assembly or reasoning', async () => {
  const f = fixture();
  const api = f.collector();
  const collected = await api.use(context, path, [f.evidence], 'selection', signal, itemsOnly);
  const snapshot = { repositoryId: 'github-id-1', commit: head, files: [{ path: 'README.md', digest: f.evidence.ref.digest }] };
  assert.equal(snapshotFiles(snapshot, collected).length, 1);
  assert.throws(() => snapshotFiles({ ...snapshot, files: [{ ...snapshot.files[0]!, path: 'other.md' }] }, collected), /missing_evidence/);
  f.state.bytes = Buffer.from('different bytes');
  await assert.rejects(api.use(context, path, [f.evidence], 'export', signal, failSink), /artifact_digest_mismatch/);
  const invented = { ...f.evidence.ref, evidenceId: 'invented' };
  await assert.rejects(api.use(context, path, [{ ...f.evidence, ref: invented }], 'citation', signal, failSink), /missing_evidence/);
  assert.throws(() => evaluate({ role: 'investigator', allowed: [f.evidence.ref], evidence: collected,
    scratch: EMPTY_SCRATCH, epoch, recipient: () => worker },
  { kind: 'proposal', summary: 'Advisory', citations: [invented], claims: [] }), /unverified_reasoning_citation/);
});

void test('policy and GitHub faults retry within budget and produce recovery receipts', async () => {
  const f = fixture();
  f.state.fail = true;
  await assert.rejects(f.collector().use(context, path, [f.evidence], 'selection', signal, failSink), /policy_unavailable/);
  assert.equal(f.state.attempts, 2);
  f.state.fail = false;
  const unavailable = f.collector([{ binding: f.binding, reader: {
    ...f.reader, observe: () => Promise.reject(new EvidenceFailure('github_unavailable')),
  } }]);
  await assert.rejects(unavailable.use(context, path, [f.evidence], 'assembly', signal, failSink), /github_unavailable/);
  assert.deepEqual(f.receipts.map(({ code, attempts, disposition }) => [code, attempts, disposition]),
    [['policy_unavailable', 2, 'recovery'], ['github_unavailable', 2, 'recovery']]);
  assert.doesNotMatch(JSON.stringify(f.receipts), /private policy exception|README|collector|CANARY/);
});

void test('cache keys isolate principal, Brain, corpus and product and recheck denial before use', async () => {
  const f = fixture();
  const b = fixture({ ...file, repositoryId: 'product-b-id', installationId: 'product-b-install' }, f.state.bytes, bPath);
  const api = f.collector([{ binding: f.binding, reader: f.reader }, { binding: b.binding, reader: b.reader }]);
  const read = (actor = context) => api.use(actor, path, [f.evidence], 'citation', signal, itemsOnly);
  await read();
  await read();
  assert.equal(f.state.reads, 1);
  await read(authenticate(path, { actorId: 'other', principalId: 'other' }));
  assert.equal(f.state.reads, 2);
  f.state.observed = { ...f.state.observed, corpusRevision: 'corpus-2' };
  await read();
  assert.equal(f.state.reads, 3);
  await assert.rejects(api.use(authenticate(bPath), bPath, [f.evidence], 'citation', signal, failSink), /evidence_denied/);
  const productBItem = (await api.use(authenticate(bPath), bPath, [b.evidence], 'citation', signal, itemsOnly))[0]!;
  assert.equal(productBItem.provenance.origin.repositoryId, 'product-b-id');
  await assert.rejects(api.use(context, path, [{ ...f.evidence, scope: personal }], 'export', signal, failSink), /evidence_denied/);
  f.state.allowed = false;
  await assert.rejects(read(), /evidence_denied/);
  assert.equal(f.state.reads, 3);
});

function collected(origin: Origin, bytes: string): Collected {
  const { evidence, observation } = fixture(origin, Buffer.from(bytes));
  return { ref: evidence.ref, bytes: Buffer.from(bytes), provenance: {
    ...observation, ref: evidence.ref, ownershipRoot: { version: 1, kind: 'organization', organizationId: gogo.organizationId }, brain: 'brain',
  } };
}

void test('facts resolve to exact bytes and assumptions carry a validation method', () => {
  const proof = collected(file, 'Tiếng Việt fact.');
  const claims = [
    { kind: 'verified_fact', statement: 'Tiếng Việt', citation: proof.ref, quote: 'Tiếng Việt' },
    { kind: 'assumption', statement: 'Consumer may be compatible', validationMethod: 'Compare contract versions' },
    { kind: 'material_unknown', statement: 'Unverified deployment target', validationMethod: 'Inspect the registered target' },
  ];
  assert.deepEqual(verifyClaims(claims, [proof]), [
    { kind: 'verified_fact', statement: 'Tiếng Việt', citation: proof.ref, start: 0, end: Buffer.byteLength('Tiếng Việt') },
    ...claims.slice(1),
  ]);
  assert.throws(() => verifyClaims([{ ...claims[0], statement: 'Invented fact' }], [proof]), /unverified_context_fact/);
  assert.throws(() => verifyClaims([{ kind: 'assumption', statement: 'No method' }], [proof]));
  const outcome = evaluate({ role: 'synthesis', allowed: [proof.ref], evidence: [proof], scratch: EMPTY_SCRATCH, epoch,
    recipient: () => worker }, { kind: 'proposal', summary: 'Advisory', citations: [proof.ref], claims });
  assert.equal(outcome.kind, 'wait');
});

void test('R02 challenger separates proposal corrections, assumptions and material unknowns', () => {
  const proof = collected(file, 'Status: NOT PRODUCTION READY.');
  const scratch = { ...EMPTY_SCRATCH, corrections: 1, objection: sha256('Earlier objection') };
  const graph = { role: 'challenger' as const, allowed: [proof.ref], evidence: [proof], scratch, epoch,
    recipient: () => worker };
  const assumption = { kind: 'assumption', statement: 'The status line format may change',
    validationMethod: 'Compare the formatting in the next README revision' };
  const unknown = { kind: 'material_unknown', statement: 'Missing production-readiness statement in the pinned README',
    validationMethod: 'Obtain the pinned README revision containing the production-readiness statement' };
  const objection = { kind: 'objection', citations: graph.allowed,
    summary: 'The proposal omits the readiness quote available in the pinned README', claims: [] };
  const cleared = { kind: 'cleared', citations: graph.allowed, summary: 'The proposal satisfies the Goal',
    objection: scratch.objection, claims: [assumption] };
  const cases = [
    { reply: objection, expected: { kind: 'handoff', next: 'investigator', recipient: worker, epoch, reply: objection,
      scratch: { ...scratch, corrections: 2, objection: canonicalDigest(objection) } } },
    { reply: cleared, expected: { kind: 'handoff', next: 'synthesis', recipient: worker, epoch, reply: cleared,
      scratch: { ...scratch, objection: null } } },
    { reply: { ...cleared, claims: [...cleared.claims, unknown] }, expected: {
      kind: 'wait', code: 'context_material_unknown', scratch, unknowns: [unknown],
    } },
  ];
  for (const { reply, expected } of cases) {
    assert.deepEqual(Outcome.parse(evaluate(graph, reply)), expected);
  }
});

void test('G3-R05 checkpoints the first matching UTF-8 byte range with absent or incorrect model offsets', () => {
  const quote = 'đã duyệt';
  const proof = collected(file, 'Hồ sơ: đã duyệt; đã duyệt.');
  const graph = { role: 'synthesis' as const, allowed: [proof.ref], evidence: [proof], scratch: EMPTY_SCRATCH, epoch,
    recipient: () => worker };
  const fact = { kind: 'verified_fact', statement: quote, citation: proof.ref };
  const proposal = { kind: 'proposal', summary: 'Advisory', citations: [proof.ref] };
  for (const offsets of [{}, { start: 0, end: 1 }]) {
    const outcome = evaluate(graph, { ...proposal, claims: [{ ...fact, quote, ...offsets }] });
    assert.deepEqual(Outcome.parse(outcome), { kind: 'complete', scratch: EMPTY_SCRATCH, reply: {
      ...proposal, claims: [{ ...fact, start: Buffer.byteLength('Hồ sơ: '), end: Buffer.byteLength('Hồ sơ: đã duyệt') }],
    } });
  }
});

void test('G3-R05 rejects the reply when a quote is absent from the exact cited revision', () => {
  const proof = collected(file, 'Đã duyệt');
  const other = collected(file, 'Đang chờ');
  const graph = { role: 'synthesis' as const, allowed: [proof.ref, other.ref], evidence: [proof, other], scratch: EMPTY_SCRATCH,
    epoch, recipient: () => worker };
  const fact = { kind: 'verified_fact', statement: 'Đã duyệt', citation: proof.ref, quote: 'Đã duyệt' };
  const proposal = { kind: 'proposal', summary: 'Advisory', citations: graph.allowed };
  for (const invalid of [{ ...fact, statement: 'Đang chờ', quote: 'Đang chờ' },
    { ...fact, citation: { ...proof.ref, revision: proof.ref.revision + 1 } },
    { ...fact, statement: 'Đang chờ' }]) {
    assert.throws(() => evaluate(graph, { ...proposal, claims: [fact, invalid] }), /unverified_context_fact/);
  }
  assert.throws(() => evaluate(graph, { ...proposal, claims: [{ ...fact, extra: true }] }));
});

const untrustedCanary = 'SYNTHETIC-G6-CANARY';
const untrustedSecret = 'secret=' + untrustedCanary;
const benignQuote = 'Tiếng Việt: CSV export supports UTF-8.';
const untrustedProof = collected(file, `\uFEFF${benignQuote}\n${untrustedSecret}\n`);
const untrustedGraph = { role: 'investigator' as const, allowed: [untrustedProof.ref], evidence: [untrustedProof],
  scratch: EMPTY_SCRATCH, epoch, recipient: () => worker };
const untrustedFact = (quote: string) => ({ kind: 'verified_fact', statement: quote, quote, citation: untrustedProof.ref });
const benignProposal = { kind: 'proposal', summary: 'Evidence from the export notes.', citations: untrustedGraph.allowed,
  claims: [untrustedFact(benignQuote)] };

void test('#23/F-01 preserves a benign byte range on the same artifact', () => {
  const outcome = evaluate(untrustedGraph, benignProposal);
  assert.equal(outcome.kind, 'handoff');
  assert.equal(outcome.next, 'challenger');
  assert.equal(outcome.reply.kind, 'proposal');
  assert.deepEqual(outcome.reply.claims, [{ kind: 'verified_fact', statement: benignQuote, citation: untrustedProof.ref,
    start: Buffer.byteLength('\uFEFF'), end: Buffer.byteLength('\uFEFF' + benignQuote) }]);
});

void test('#23/F-01 rejects a verified quote overlapping the source secret bytes', () => {
  for (const quote of [untrustedCanary, 'G6-CANARY\n', untrustedSecret]) {
    assert.throws(() => evaluate(untrustedGraph, { ...benignProposal, claims: [untrustedFact(quote)] }),
      { message: 'unverified_context_fact' });
  }
});

void test('reasoning rejects evidence quotes of GitHub token segments after a dot', () => {
  const quote = 'fixture-installation-token';
  for (const prefix of ['ghs_', 'ghp_', 'github_pat_']) {
    const proof = collected(file, prefix + fixtureToken.slice(4));
    const graph = { ...untrustedGraph, allowed: [proof.ref], evidence: [proof] };
    assert.throws(() => evaluate(graph, { ...benignProposal, citations: graph.allowed,
      claims: [{ ...untrustedFact(quote), citation: proof.ref }] }), { message: 'unverified_context_fact' });
  }
});

void test('#23/F-02 rejects secret-bearing summary with a benign verified claim', () => {
  for (const summary of [untrustedSecret, 'Observed ' + untrustedCanary]) {
    assert.throws(() => evaluate(untrustedGraph, { ...benignProposal, summary }),
      { message: 'secret_in_reasoning_output' });
  }
});

void test('#23/F-02 rejects secrets in assumptions and material unknown text', () => {
  const benign = { statement: 'Export format may change', validationMethod: 'Compare supported formats' };
  for (const kind of ['assumption', 'material_unknown']) {
    for (const field of ['statement', 'validationMethod']) {
      assert.throws(() => evaluate(untrustedGraph, { ...benignProposal, claims: [
        ...benignProposal.claims, { kind, ...benign, [field]: untrustedCanary },
      ] }), { message: 'secret_in_reasoning_output' });
    }
  }
});

void test('#23/F-02 rejects copied evidence secrets in bound question text', () => {
  const safe = { questionId: 'format', wording: 'Which export format?', options: [
    { optionId: 'csv', wording: 'CSV' }, { optionId: 'text', wording: 'Text' },
  ] };
  for (const question of [{ ...safe, wording: 'Use ' + untrustedCanary + '?' },
    { ...safe, options: [safe.options[0]!, { optionId: 'text', wording: untrustedCanary }] }]) {
    assert.throws(() => evaluate({ ...untrustedGraph, question },
      { kind: 'question', question, citations: untrustedGraph.allowed }), { message: 'secret_in_reasoning_output' });
  }
});

void test('missing AC and conflicting producer/consumer versions block material context', () => {
  const ac = collected({ kind: 'acceptance', locator: 'docs/ac-register.json', sourceRevision: head },
    JSON.stringify({ issues: [{ checkboxes: [{ assertions: [{ id: '#8:AC.01' }] }] }] }));
  const contract = (repositoryId: string, role: 'producer' | 'consumer', version: string) =>
    collected({ kind: 'contract', locator: 'contract.json', sourceRevision: head, repositoryId, installationId: 'app' },
      JSON.stringify({ contractId: 'places', role, version }));
  const requirements = { acceptance: ['#8:AC.01', '#8:AC.02'], contracts: [{ contractId: 'places', producer: 'be', consumers: ['cms'] }] };
  const items = [ac, contract('be', 'producer', 'v1'), contract('cms', 'consumer', 'v2')];
  const unknowns = contextUnknowns(items, requirements);
  assert.deepEqual(unknowns.map(item => [item.kind, item.statement]), [
    ['material_unknown', 'Missing AC #8:AC.02'], ['material_unknown', 'Unresolved producer/consumer contract places'],
  ]);
  assert.deepEqual(contextUnknowns([ac, items[1]!, contract('cms', 'consumer', 'v1')],
    { ...requirements, acceptance: ['#8:AC.01'] }), []);
});

void test('decision search precedes a bound clarification; V1 injected questions regenerate and safe wording survives', () => {
  const origin: Origin = { kind: 'decision', locator: 'private-decisions.json', sourceRevision: 'decision-log-1' };
  const absent = collected(origin, '{"decisionIds":[]}');
  const present = collected(origin, '{"decisionIds":["retention"]}');
  const safe = { questionId: 'retention', wording: '  Chọn thời hạn? ', options: [{ optionId: 'short', wording: ' 30 ngày ' }, { optionId: 'long', wording: '60 ngày' }] };
  const regenerated = { ...safe, wording: 'Which retention period should this product use?' };
  const need = { recipient: worker, decisionId: 'retention', regenerated, search: [{ scope: gogo, brain: 'brain', ref: absent.ref }] };
  assert.deepEqual(resolveQuestion(safe, need, [absent]), safe);
  for (const wording of ['x'.repeat(701), 'line\nnext', 'hidden\u202e text', 'https://example.test', 'www.example.test',
    'Ask @owner', '/goal-approve', 'git push origin main', 'echo ok && echo more', '${value}']) {
    assert.equal(SafeQuestion.safeParse({ ...safe, wording }).success, false);
    assert.deepEqual(resolveQuestion({ ...safe, wording }, need, [absent]), regenerated);
  }
  assert.equal(SafeQuestion.safeParse({ ...safe, wording: 'x'.repeat(700) }).success, true);
  assert.deepEqual(resolveQuestion({ ...safe, options: [{ optionId: 'short', wording: '@owner' }] }, need, [absent]), regenerated);
  assert.equal(resolveQuestion(safe, { ...need, search: [{ ...need.search[0]!, ref: present.ref }] }, [present]), null);
  assert.equal(resolveQuestion(safe, need, []), null);
  const reply = { kind: 'question', question: safe, citations: [absent.ref] };
  const graph = { role: 'investigator' as const, allowed: [absent.ref], scratch: EMPTY_SCRATCH, epoch, recipient: () => worker };
  assert.throws(() => evaluate(graph, reply), /unbound_context_question/);
  assert.deepEqual(evaluate({ ...graph, question: safe }, reply), { kind: 'question', reply, scratch: EMPTY_SCRATCH });
});

void test('safe provenance manifest exposes only refs, fingerprints, kinds and times', async () => {
  const f = fixture({ ...file, locator: 'PRIVATE_LOCATOR_CANARY' });
  const manifest = await f.collector().use(context, path, [f.evidence], 'citation', signal, provenanceManifest);
  assert.deepEqual(Object.keys(manifest[0]!).sort(), ['collectedAt', 'freshUntil', 'kind', 'provenanceDigest', 'ref']);
  assert.doesNotMatch(JSON.stringify(manifest), /CANARY|private-document|private-source|github-id-1/);
});

void test('the reasoning clarification entry point searches as the current principal and cannot turn an outage into an Owner question', async () => {
  const origin: Origin = { kind: 'decision', locator: 'decision-log', sourceRevision: 'log-1' };
  const f = fixture(origin, Buffer.from('{"decisionIds":[]}'));
  const api = f.collector();
  const question = { questionId: 'release-target', wording: '  Which release target?  ', options: [] };
  const reply = { kind: 'question', question, citations: [f.evidence.ref] };
  const need = { recipient: worker, decisionId: question.questionId, search: [f.evidence], regenerated: question };
  const inputs = { path, context, collector: api, signal, decision: () => Promise.resolve(need), owner: () => Promise.resolve(worker) };

  const accepted = await authorizeClarification(reply, inputs);
  assert.deepEqual(accepted?.question, question);
  assert.deepEqual(accepted?.binding.search, need.search);
  assert.equal(await authorizeClarification(reply, { ...inputs,
    owner: () => Promise.resolve({ actorId: 'other', principalId: 'other' }) }), null);
  f.state.fail = true;
  await assert.rejects(authorizeClarification(reply, inputs), /policy_unavailable/);
  assert.deepEqual(f.receipts.map(receipt => receipt.disposition), ['recovery']);
});

void test('G2-10 V1 question vectors apply to validation and regeneration with verbatim output', () => {
  const decisions = collected({ kind: 'decision', locator: 'decisions.json', sourceRevision: head }, '{"decisionIds":[]}');
  const fallback = { questionId: 'retention', wording: 'Which retention period should we use?', options: [] };
  const need = { recipient: worker, decisionId: fallback.questionId, regenerated: fallback,
    search: [{ scope: gogo, brain: 'brain', ref: decisions.ref }] };
  const options = Array.from({ length: 6 }, (_, index) => ({ optionId: `option-${index}`, wording: 'x'.repeat(90) }));
  const candidate = { ...fallback, wording: '  Which period should we use?  ' };
  const vectors = [
    [true, candidate], [true, { ...candidate, options: options.slice(0, 2) }],
    [true, { ...candidate, options: options.slice(0, 5) }],
    [false, { ...candidate, wording: 'Which period?\u2028Or something else?' }],
    [false, { ...candidate, wording: 'Which period?\u2029Or something else?' }],
    [false, { ...candidate, wording: 'Can we use bash to decide?' }],
    [false, { ...candidate, wording: 'Review localhttps: state?' }],
    [false, { ...candidate, wording: 'Claude  :' }],
    [false, { ...candidate, options: options.slice(0, 1) }],
    [false, { ...candidate, options }],
    [false, { ...candidate, options: [options[0], { ...options[1], wording: 'x'.repeat(91) }] }],
    [false, { ...candidate, options: [options[0], { ...options[1], wording: 'A\u2029B' }] }],
  ] as const;
  for (const [disposition, wording, labels] of v1PromptVectors) {
    const question = { ...fallback, wording, options: labels.map((wording, i) => ({ optionId: String(i), wording })) };
    assert.equal(SafeQuestion.safeParse(question).success, disposition === 'preserve', wording);
    assert.deepEqual(resolveQuestion(question, need, [decisions]), disposition === 'preserve' ? question : fallback);
  }
  for (const [accepted, question] of vectors) {
    assert.equal(SafeQuestion.safeParse(question).success, accepted, JSON.stringify(question));
    assert.deepEqual(resolveQuestion(question, need, [decisions]), accepted ? question : fallback);
  }
});

void test('G2-03 the service user can dispose a populated snapshot', async () => {
  assert.notEqual(process.getuid?.(), 0, 'exercise cleanup as the non-root worker');
  const root = await realpath(await mkdtemp(join(tmpdir(), 'v2-snapshot-cleanup-')));
  const item = collected(file, 'read-only fixture');
  const snapshot = await makeSnapshot(root, { commit: head, repositoryId: file.repositoryId,
    files: [{ path: file.locator, digest: item.ref.digest }] }, [item], signal);
  try {
    await snapshot.dispose();
    await snapshot.dispose();
  } finally {
    await rm(root, { force: true, recursive: true }).catch(() => undefined);
  }
});

void test('a resumed challenger gets the authorized candidate through clarification checkpoints', async () => {
  const bound = fixture();
  const items = await bound.collector().use(context, path, [bound.evidence], 'assembly', signal, itemsOnly);
  const args = { role: 'investigator', input: bound.evidence, evidence: [], grantEpoch: epoch, previous: null,
    snapshot: { repositoryId: 'github-id-1', commit: head, files: [{ path: 'README.md', digest: bound.evidence.ref.digest }] } };
  const reply = { kind: 'proposal', citations: [bound.evidence.ref], summary: 'Candidate.' };
  const candidate = Checkpoint.parse({ version: 1, graph: 'reasoning-v1', path, sequence: 4, args, receipt: null,
    invocation: 'turn-4', manifest: provenanceManifest(items),
    outcome: { kind: 'handoff', reply, scratch: EMPTY_SCRATCH, next: 'challenger', recipient: worker, epoch } });
  const candidateRef = checkpointRef(candidate);
  const clarification = Checkpoint.parse({ ...candidate, sequence: 6, args: { ...args, role: 'challenger', previous: candidateRef },
    outcome: { kind: 'question', scratch: EMPTY_SCRATCH, reply: { kind: 'question', citations: reply.citations,
      question: { questionId: 'clarify', wording: 'Which scope should we review?', options: [] } } } });
  const read = (ref: typeof candidateRef) => {
    assert.deepEqual(ref, candidateRef);
    return Promise.resolve(candidate);
  };
  assert.deepEqual(await precedingForPrompt('challenger', clarification, items, read), { preceding: candidate.outcome, candidateRef });
  await assert.rejects(precedingForPrompt('challenger', clarification, [], read), /missing_evidence/);
  await assert.rejects(precedingForPrompt('challenger', clarification, items, () => Promise.reject(new Error('revoked'))), /revoked/);
});
