// #575 TGP-P2a: critique attestation contract, Node-side consumer, verifier refusal matrix and offline guards on
// migration 0107. PostgreSQL consumption, the fence and the Commands transaction need a server (PG cases, not here).
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { canonicalDigest, planDigest } from '../../src/contracts/digests.ts';
import type { CritiqueAttestationClaims, CritiqueAttestationExpected } from '../../src/contracts/critique-attestation.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { DomainDenial } from '../../src/contracts/scope.ts';
import type { PlanCritiqueChecks } from '../../src/planning/critique-ledger.ts';
import type { ReviewTicket } from '../../src/planning/owner-review.ts';
import { independentCritique } from '../fixtures/critique.ts';
import { gogo, owner as ownerSubject, planAuthority, reviewer, worker } from './fixtures.ts';

// Loaded per test: before #575 each case fails on the missing module, not on a file-level import crash.
const contract = () => import('../../src/contracts/critique-attestation.ts');
const persistence = () => import('../../src/persistence/critique-attestation.ts');
const verifierModule = () => import('../../src/planning/critique-verifier.ts');
const ledger = () => import('../../src/planning/critique-ledger.ts');

const issued = '2026-12-24T03:00:00.000Z';
const minute = 60_000;
const at = (ms: number) => new Date(Date.parse(issued) + ms).toISOString();
const verifierKey = generateKeyPairSync('ed25519');
const otherKey = generateKeyPairSync('ed25519');
const verifierSubject = { actorId: 'critique-verifier', principalId: 'gogo-critique-verifier' };
const environmentId = 'mini-dev';
const { plan } = planAuthority();
const entries = independentCritique(plan);
const records = entries.map(entry => ({ planDigest: planDigest(plan), entry }));
const schedule = entries[0]!;
assert.equal(schedule.kind, 'schedule');
const ticket: ReviewTicket = {
  reviewId: '2d0c3f1e-1c55-4a5f-9a3c-5f1f0b8f2b10', owner: ownerSubject, sessionId: 'telegram-session', membershipEpoch: 1,
  telegram: { botId: '1001', chatId: '-2001', topicId: '301', userId: '401' }, commandRevision: 2, scopeEpoch: 3,
  expiresAt: at(30 * minute),
  plan: { path: plan.path, digest: planDigest(plan), revision: plan.revision, manifestDigest: schedule.manifestDigest, taskId: null,
    confirmationDigest: 'c'.repeat(64) },
  question: null, runApprovalId: null, buttons: [{ kind: 'approve', token: 'a'.repeat(22) }],
};
const checks = { records, schedule, mapped: [], requirements: { acceptance: [], contracts: [] }, current: entries } as unknown as PlanCritiqueChecks;
const telegramContext = { channel: 'gogo_telegram' } as TenantContext;
// No P0/P1 finding in the fixture ledger: the closure digest of an empty readback list.
const noClosures = canonicalDigest([]);
const input = (overrides: Partial<{ plan: typeof plan; ticket: ReviewTicket; checks: PlanCritiqueChecks }> = {}) => ({
  context: telegramContext, plan, ticket, commandId: 'command-1', review: undefined as never, checks, ...overrides,
});

async function claimsFor(change: (claims: CritiqueAttestationClaims) => void = () => undefined) {
  const { expectedCritiqueAttestation, spkiDigest, ticketBinding } = await persistence();
  const expected = expectedCritiqueAttestation(environmentId, input(), ticketBinding(ticket), noClosures);
  const keyDigest = spkiDigest(verifierKey.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'));
  const claims: CritiqueAttestationClaims = {
    version: 1, kind: 'critique-attestation', attestationId: 'ca-1', nonce: 'd'.repeat(64), environmentId, policyDigest: 'e'.repeat(64),
    goal: expected.goal, owner: expected.owner, ticket: expected.ticket, decision: 'approve', plan: expected.plan, digests: expected.digests,
    critique: { ...expected.critique, freshUntil: at(60 * minute) },
    evidence: { fenceDigest: 'f'.repeat(64), freshUntil: at(60 * minute) },
    verifier: { subject: verifierSubject, scope: gogo, membershipEpoch: 1, pinId: 'critique-pin', keyDigest, pinEpoch: 1,
      purpose: 'critique-verify', grant: { ref: { grantId: 'verifier-export', revision: 1, revokeEpoch: 0 }, resourceScope: gogo,
        brainId: 'fixture', expiresAt: at(60 * minute) } },
    gate: { killEpoch: 0 }, issuedAt: issued, expiresAt: at(5 * minute),
  };
  change(claims);
  return { claims, keyDigest, expected };
}

async function signed(change?: (claims: CritiqueAttestationClaims) => void, key = verifierKey) {
  const { CritiqueAttestationClaimsSchema, critiqueAttestationDigest } = await contract();
  const { issuerProof } = await import('../../src/contracts/delegation-envelope.ts');
  const { claims, keyDigest, expected } = await claimsFor(change);
  const parsed = CritiqueAttestationClaimsSchema.parse(claims);
  return { attestation: { claims: parsed, proof: issuerProof(critiqueAttestationDigest(parsed), key) }, keyDigest, expected };
}

const denialOf = (work: () => unknown) => {
  try { work(); } catch (error) { if (error instanceof DomainDenial) return error.message; throw error; }
  return null;
};

void test('#575 a signed attestation verifies only against the pinned verifier key', async () => {
  const { verifyCritiqueAttestation } = await contract();
  const { attestation, keyDigest } = await signed();
  assert.equal(verifyCritiqueAttestation(attestation, keyDigest), true);
  const { spkiDigest } = await persistence();
  const other = spkiDigest(otherKey.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'));
  assert.equal(verifyCritiqueAttestation(attestation, other), false);
  const forged = await signed(undefined, otherKey);
  assert.equal(verifyCritiqueAttestation(forged.attestation, keyDigest), false);
  const tampered = structuredClone(attestation);
  tampered.claims.plan.revision += 1;
  assert.equal(verifyCritiqueAttestation(tampered, keyDigest), false);
});

void test('#575 attestation lifetime is at most five minutes and never past a parent deadline', async () => {
  const { CritiqueAttestationClaimsSchema, clampCritiqueAttestationExpiry } = await contract();
  const parse = async (change: (claims: CritiqueAttestationClaims) => void) =>
    CritiqueAttestationClaimsSchema.safeParse((await claimsFor(change)).claims).success;
  assert.equal(await parse(() => undefined), true);
  assert.equal(await parse(claims => { claims.expiresAt = at(5 * minute + 1); }), false);
  assert.equal(await parse(claims => { claims.expiresAt = issued; }), false);
  assert.equal(await parse(claims => { claims.ticket.expiresAt = at(4 * minute); }), false);
  assert.equal(await parse(claims => { claims.critique.freshUntil = at(4 * minute); }), false);
  assert.equal(await parse(claims => { claims.evidence.freshUntil = at(4 * minute); }), false);
  assert.equal(await parse(claims => { claims.verifier.grant.expiresAt = at(4 * minute); }), false);
  assert.equal(clampCritiqueAttestationExpiry(issued, [at(60 * minute)]), at(5 * minute));
  assert.equal(clampCritiqueAttestationExpiry(issued, [at(2 * minute), at(60 * minute)]), at(2 * minute));
  assert.equal(clampCritiqueAttestationExpiry(issued, [issued]), null);
});

void test('#575 a verifier pin with another purpose is rejected', async () => {
  const { CritiqueAttestationClaimsSchema } = await contract();
  for (const purpose of ['verify', 'command', 'owner-approval']) {
    const { claims } = await claimsFor(value => { value.verifier.purpose = purpose as never; });
    assert.equal(CritiqueAttestationClaimsSchema.safeParse(claims).success, false, purpose);
  }
});

void test('#575 every changed binding is a mismatch: plan, revision, evidence, history, ticket, decision, owner', async () => {
  const { critiqueAttestationMismatch } = await contract();
  const { critiqueHistoryDigest } = await ledger();
  const { attestation, expected } = await signed();
  assert.equal(critiqueAttestationMismatch(attestation.claims, expected), null);
  const changed = (change: (value: CritiqueAttestationExpected) => void) => { const value = structuredClone(expected); change(value); return value; };
  const cases: [string, CritiqueAttestationExpected, string][] = [
    ['plan revision', changed(value => { value.plan.revision += 1; }), 'plan'],
    ['plan digest', changed(value => { value.plan.digest = '0'.repeat(64); }), 'plan'],
    ['base revision', changed(value => { value.plan.baseRevisions = ['other-base']; }), 'plan'],
    ['effective config', changed(value => { value.digests.effectiveConfigDigest = '0'.repeat(64); }), 'digests'],
    ['grant snapshot', changed(value => { value.digests.grantSnapshotDigest = '0'.repeat(64); }), 'digests'],
    ['evidence manifest', changed(value => { value.critique.manifestDigest = '0'.repeat(64); }), 'critique'],
    ['schedule', changed(value => { value.critique.scheduleDigest = '0'.repeat(64); }), 'critique'],
    ['critique history', changed(value => { value.critique.historyDigest = critiqueHistoryDigest(records.slice(1)); }), 'critique'],
    ['finding closure readback', changed(value => { value.critique.closureDigest = '0'.repeat(64); }), 'critique'],
    ['another ticket', changed(value => { value.ticket.reviewId = '7e0c3f1e-1c55-4a5f-9a3c-5f1f0b8f2b10'; }), 'ticket'],
    ['ticket revision', changed(value => { value.ticket.commandRevision += 1; }), 'ticket'],
    ['ticket digest', changed(value => { value.ticket.digest = '0'.repeat(64); }), 'ticket'],
    ['another goal', changed(value => { value.goal.goalId = 'goal-2'; }), 'goal'],
    ['another owner', changed(value => { value.owner = reviewer; }), 'owner'],
    ['another environment', changed(value => { value.environmentId = 'other-env'; }), 'environment'],
  ];
  for (const [label, value, reason] of cases) assert.equal(critiqueAttestationMismatch(attestation.claims, value), reason, label);
});

void test('#575 the verifier must not be the Owner, the plan author or a critic', async () => {
  const { critiqueAttestationMismatch } = await contract();
  const author = plan.planning.author.subject;
  for (const subject of [ownerSubject, author, reviewer]) {
    const { attestation, expected } = await signed(claims => { claims.verifier.subject = subject; });
    assert.equal(critiqueAttestationMismatch(attestation.claims, expected), 'verifier_not_independent', subject.actorId);
  }
});

void test('#575 consumer verifies signature, pin epoch, revocation and every binding before PostgreSQL consumes', async () => {
  const { verifiedCritiqueCandidate } = await persistence();
  const { attestation, keyDigest } = await signed();
  const row = (pin: Partial<{ keyDigest: string; epoch: number; revoked: boolean }> = {}, value = attestation) =>
    ({ claims: value.claims, proof: value.proof, pin: { keyDigest, epoch: 1, revoked: false, ...pin } });
  assert.equal(verifiedCritiqueCandidate(environmentId, input(), row(), noClosures).claims.attestationId, 'ca-1');
  assert.equal(denialOf(() => verifiedCritiqueCandidate(environmentId, input(), null, noClosures)), 'critique_attestation_required');
  assert.equal(denialOf(() => verifiedCritiqueCandidate(environmentId, input(), row({ revoked: true }), noClosures)), 'critique_attestation_signature');
  assert.equal(denialOf(() => verifiedCritiqueCandidate(environmentId, input(), row({ epoch: 2 }), noClosures)), 'critique_attestation_signature');
  const { spkiDigest } = await persistence();
  const repinned = spkiDigest(otherKey.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'));
  assert.equal(denialOf(() => verifiedCritiqueCandidate(environmentId, input(), row({ keyDigest: repinned }), noClosures)), 'critique_attestation_signature');
  // The locked ticket or live plan moved after signing.
  const movedPlan = { ...plan, revision: plan.revision + 1 };
  assert.equal(denialOf(() => verifiedCritiqueCandidate(environmentId, input({ plan: movedPlan }), row(), noClosures)), 'critique_attestation_plan');
  const movedTicket = { ...ticket, commandRevision: ticket.commandRevision + 1 };
  assert.equal(denialOf(() => verifiedCritiqueCandidate(environmentId, input({ ticket: movedTicket }), row(), noClosures)), 'critique_attestation_ticket');
  const otherTicket = { ...ticket, reviewId: '7e0c3f1e-1c55-4a5f-9a3c-5f1f0b8f2b10' };
  assert.equal(denialOf(() => verifiedCritiqueCandidate(environmentId, input({ ticket: otherTicket }), row(), noClosures)), 'critique_attestation_ticket');
  const movedHistory: PlanCritiqueChecks = { ...checks, records: records.slice(1) };
  assert.equal(denialOf(() => verifiedCritiqueCandidate(environmentId, input({ checks: movedHistory }), row(), noClosures)), 'critique_attestation_critique');
  const tampered = structuredClone(attestation);
  tampered.claims.decision = 'reject' as never;
  assert.equal(denialOf(() => verifiedCritiqueCandidate(environmentId, input(), row({}, tampered), noClosures)), 'critique_attestation_invalid');
  // A P0/P1 closure read back differently at the Duyệt than at attest.
  assert.equal(denialOf(() => verifiedCritiqueCandidate(environmentId, input(), row(), '0'.repeat(64))), 'critique_attestation_critique');
});

void test('#575 verifier refuses a builder subject or key, a wrong pin, a killed gate and an unproven fence', async () => {
  const { verifierRefusal } = await verifierModule();
  const { spkiDigest } = await persistence();
  const keyDigest = spkiDigest(verifierKey.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'));
  const view = {
    now: issued, environmentId, policyDigest: 'e'.repeat(64), consumed: false, ticketDigest: canonicalDigest(ticket),
    ticket: { reviewId: ticket.reviewId, owner: ticket.owner, sessionId: ticket.sessionId, telegram: ticket.telegram!,
      commandRevision: ticket.commandRevision, expiresAt: ticket.expiresAt, plan: ticket.plan! },
    head: { planId: plan.path.planId, revision: 2, scopeEpoch: 3 }, plan, planDigest: planDigest(plan), owner: ownerSubject,
    gateOpen: true, killEpoch: 0, pin: { pinId: 'critique-pin', keyDigest, epoch: 1 }, membershipEpoch: 1,
    roles: [{ subject: worker, keyDigest: 'b'.repeat(64) }], fence: { complete: true, digest: 'f'.repeat(64), freshUntil: at(60 * minute), sources: 1 },
  };
  const refuse = (change: Partial<typeof view>, subject = verifierSubject) => verifierRefusal({ ...view, ...change }, subject, keyDigest, environmentId);
  assert.equal(refuse({}), null);
  assert.equal(refuse({}, worker), 'verifier_not_independent');
  assert.equal(refuse({}, ownerSubject), 'verifier_not_independent');
  assert.equal(refuse({ roles: [{ subject: worker, keyDigest }] }), 'verifier_not_independent');
  assert.equal(refuse({ pin: { ...view.pin, keyDigest: 'b'.repeat(64) } }), 'pin');
  assert.equal(refuse({ gateOpen: false }), 'killed');
  assert.equal(refuse({ membershipEpoch: null as never }), 'membership');
  assert.equal(refuse({ consumed: true }), 'ticket');
  assert.equal(refuse({ fence: { ...view.fence, complete: false } }), 'evidence');
  assert.equal(refuse({ environmentId: 'other' }), 'environment');
});

void test('#575 history digest covers every attested record, independent of order', async () => {
  const { critiqueHistoryDigest } = await ledger();
  assert.equal(critiqueHistoryDigest(records), critiqueHistoryDigest([...records].reverse()));
  assert.notEqual(critiqueHistoryDigest(records), critiqueHistoryDigest(records.slice(1)));
  assert.equal(canonicalDigest(records) === critiqueHistoryDigest(records), false);
});

// Offline guards on migration 0107 (the PostgreSQL behaviour itself is proven only where a server runs).
const migration = async () => (await import('node:fs/promises')).readFile(new URL('../../migrations/0107_critique_attestation.sql', import.meta.url), 'utf8')
  .then(sql => sql.replace(/--[^\n]*/gu, ''));

void test('#575 migration 0107 keeps both tables definer-only under FORCE RLS with consume-once keys', async () => {
  const sql = await migration();
  const { migrationRegistry } = await import('../../src/persistence/postgres.ts');
  assert.ok(migrationRegistry.migrations.includes('0107_critique_attestation.sql'));
  assert.ok(migrationRegistry.cuts.at(-1)?.manifest.has('0107_critique_attestation.sql'));
  for (const table of ['critique_verifier_pins', 'critique_attestations']) {
    assert.match(sql, new RegExp(String.raw`ALTER TABLE v2\.${table} FORCE ROW LEVEL SECURITY`, 'u'), table);
    assert.doesNotMatch(sql, new RegExp(String.raw`GRANT [^;]* ON (?:TABLE )?v2\.${table}\b`, 'u'), table);
  }
  assert.match(sql, /PRIMARY KEY \(scope_id, goal_id, review_id, decision, attestation_id\)/u);
  assert.match(sql, /CREATE UNIQUE INDEX critique_attestation_consumed_once ON v2\.critique_attestations \(scope_id, goal_id, review_id, decision\)\s+WHERE consumed_at IS NOT NULL/u);
  assert.match(sql, /purpose text NOT NULL CHECK \(purpose = 'critique-verify'\)/u);
  assert.match(sql, /CHECK \(expires_at > issued_at AND expires_at <= issued_at \+ interval '5 minutes'\)/u);
});

void test('#575 migration 0107 functions are pinned definers revoked from PUBLIC; app reaches only record, candidate, consume, context', async () => {
  const sql = await migration();
  const functions = [...sql.matchAll(/CREATE FUNCTION (v2\.[a-z_]+)\(/gu)].map(match => match[1]!);
  assert.ok(functions.length >= 12);
  for (const fn of functions) {
    assert.match(sql, new RegExp(String.raw`REVOKE ALL ON FUNCTION ${fn.replace('.', '\\.')}\(`, 'u'), fn);
    const body = sql.slice(sql.indexOf(`CREATE FUNCTION ${fn}(`));
    assert.match(body.slice(0, body.indexOf(' AS $$')), /SET search_path = pg_catalog, pg_temp/u, fn);
  }
  const grants = [...sql.matchAll(/GRANT EXECUTE ON FUNCTION (v2\.[a-z_]+)\([^)]*\) TO ([^;]+);/gu)].map(match => [match[1], match[2]!.trim()]);
  assert.deepEqual(grants, [
    ['v2.critique_attestation_context', 'v2_app'], ['v2.record_critique_attestation', 'v2_app'],
    ['v2.critique_attestation_candidate', 'v2_app'], ['v2.consume_critique_attestation', 'v2_app'],
    ['v2.enroll_critique_verifier_pin', 'v2_provision'], ['v2.revoke_critique_verifier_pin', 'v2_provision, v2_runtime_admin'],
  ]);
  // Consumption rechecks every SQL-visible binding at the database clock: pin, policy, expiry, kill gate, membership,
  // the verifier's own export grant, independence, the ticket, the plan head and the evidence fence.
  const problem = sql.slice(sql.indexOf('CREATE FUNCTION v2.critique_attestation_problem('), sql.indexOf('CREATE FUNCTION v2.record_critique_attestation('));
  for (const reason of ['pin', 'policy', 'binding', 'expired', 'killed', 'membership', 'grant', 'independence', 'ticket', 'plan', 'evidence']) {
    assert.match(problem, new RegExp(`RETURN '${reason}';`, 'u'), reason);
  }
  assert.match(problem, /v2\.live_grant\([^;]*'brain', signed_claims#>>'\{verifier,grant,brainId\}', 'export', 'verify'\)/u);
  const consume = sql.slice(sql.indexOf('CREATE FUNCTION v2.consume_critique_attestation('));
  assert.match(consume, /FOR UPDATE;[\s\S]*v2\.critique_attestation_problem\([\s\S]*UPDATE v2\.critique_attestations SET consumed_command_id/u);
});

void test('#575 verifier requires the consent grant used for every exported source', async () => {
  const { readPlanCritiqueEvidence } = await ledger();
  const source = checks.schedule.evidence[0]!;
  const ref = { grantId: 'consent', revision: 1, revokeEpoch: 0 };
  const consent = { ref, resourceScope: source.scope, brainId: source.brain };
  const read = (consentGrants?: (typeof ref | null)[]) => readPlanCritiqueEvidence(
    { channel: 'worker' } as TenantContext, plan, { requirements: checks.requirements, ownerQuestions: [],
      readEvidence: () => Promise.resolve({ manifestDigest: schedule.manifestDigest, contracts: [], acceptance: [],
        ...(consentGrants && { consentGrants }) }) }, checks, false, true, consent);
  for (const missing of [undefined, [], [null], [{ ...ref, revokeEpoch: 1 }]]) {
    await assert.rejects(read(missing), { message: 'critique_verifier_consent_unavailable' });
  }
  assert.equal(await read(checks.schedule.evidence.map(() => ref)), noClosures);
});

void test('#575 F-03 finding closures are read back at attest and their digest binds the Duyệt', async () => {
  const { findingClosureDigest } = await ledger();
  const review = { requirements: { acceptance: [], contracts: [] }, ownerQuestions: [], readEvidence: () => assert.fail('no export') };
  const signal = new AbortController().signal;
  assert.equal(await findingClosureDigest(telegramContext, plan, review, records, signal), noClosures);
  const verdictIndex = records.findIndex(({ entry }) => entry.kind === 'verdict');
  const verdict = records[verdictIndex]!;
  assert.equal(verdict.entry.kind, 'verdict');
  const evidenceRef = { evidenceId: 'fix-evidence', revision: 1, digest: 'c'.repeat(64) };
  const dod = { version: 1, dodId: 'dod-1', assertion: 'Tests pass', verificationCheckId: 'test', evidenceRequired: true };
  const finding = { findingId: 'finding-p1', severity: 'P1', evidence: [evidenceRef], dod };
  const withFinding = structuredClone(records);
  const entry = withFinding[verdictIndex]!.entry;
  if (entry.kind !== 'verdict') return assert.fail('verdict');
  entry.critique.findings = [finding as never];
  const fixer = { actorId: 'fixer', principalId: 'gogo-fixer' };
  const checker = { actorId: 'checker', principalId: 'gogo-checker' };
  const disposition = { kind: 'verified', findingId: 'finding-p1', evidence: evidenceRef, actor: checker,
    source: { scope: gogo, brain: 'fixture', ref: evidenceRef }, proofDigest: 'd'.repeat(64) };
  withFinding.push({ planDigest: planDigest(plan), entry: disposition as never });
  // No readback adapter: an open P1 closure blocks the attestation.
  await assert.rejects(findingClosureDigest(telegramContext, plan, review, withFinding, signal), { message: 'independent_plan_critique_required' });
  const successor = { ...plan, planning: { ...plan.planning, replan: {
    triggers: [{ kind: 'failed_verification' as const, path: plan.path, planDigest: planDigest(plan), source: evidenceRef, taskIds: [] }],
    rationale: 'repair', diff: { added: [], removed: [], changed: [], bindings: [], scope: [], dod: [] },
    affected: [], carried: [], findings: [evidenceRef],
  } } };
  await assert.rejects(findingClosureDigest(telegramContext, successor, review, withFinding, signal),
    { message: 'independent_plan_critique_required' });
  const fixSha = 'e'.repeat(40);
  let reads = 0;
  const findingClosure = {
    readFix: () => { reads++; return Promise.resolve({ fixSha, fixedBy: fixer }); },
    readVerification: () => Promise.resolve({ ref: evidenceRef, findingId: 'finding-p1', dodDigest: canonicalDigest(dod),
      testedSha: fixSha, verifiedBy: checker, result: 'pass' }),
  };
  const resolved = await findingClosureDigest(telegramContext, plan, { ...review, findingClosure }, withFinding, signal);
  assert.notEqual(resolved, noClosures);
  assert.equal(reads, 1);
  // The Duyệt reads the closure again: a fix that moved to another SHA no longer matches what was signed.
  const moved = { ...findingClosure, readFix: () => Promise.resolve({ fixSha: 'f'.repeat(40), fixedBy: fixer }) };
  await assert.rejects(findingClosureDigest(telegramContext, plan, { ...review, findingClosure: moved }, withFinding, signal),
    { message: 'independent_plan_critique_required' });
});

void test('#575 F-07 a Telegram profile that accepts Duyệt refuses to start without a critique gate', async () => {
  const { requireTelegramCritiqueGate, critiqueAttestationGate } = await persistence();
  for (const decisions of [['approve'], ['approve', 'reject', 'changes', 'run']]) {
    assert.throws(() => requireTelegramCritiqueGate({}, decisions), { message: 'telegram_critique_gate_required' });
    assert.doesNotThrow(() => requireTelegramCritiqueGate({ telegramCritique: critiqueAttestationGate(environmentId) }, decisions));
  }
  assert.doesNotThrow(() => requireTelegramCritiqueGate({}, ['reject']));
});

void test('#575 F-04 the verifier ticket view carries no callback tokens and binds the Owner ticket digest', async () => {
  const { TicketBindingSchema, ticketBinding } = await persistence();
  const view = ticketBinding(ticket);
  assert.equal(view.digest, canonicalDigest(ticket));
  assert.deepEqual(TicketBindingSchema.parse(view), view);
  assert.ok(!('buttons' in view));
  for (const { token } of ticket.buttons) assert.ok(token.length > 0 && !JSON.stringify(view).includes(token));
  assert.throws(() => TicketBindingSchema.parse({ ...view, buttons: ticket.buttons }));
});

void test('#575 migration 0107 binds the verifier to one open ticket, locks the pin and fences its grants', async () => {
  const sql = await migration();
  const context = sql.slice(sql.indexOf('CREATE FUNCTION v2.critique_attestation_context('), sql.indexOf('CREATE FUNCTION v2.critique_attestation_problem('));
  // F-04: the open ticket is checked before any other read, and callback tokens never leave.
  assert.ok(context.indexOf('critique_open_ticket(goal_scope, goal_key, review_key)') < context.indexOf('FROM v2.goal_heads'));
  assert.doesNotMatch(context, /'ticket', ticket[,)]/u);
  assert.doesNotMatch(context, /buttons/u);
  assert.match(sql, /CREATE POLICY critique_attestation_read ON v2\.goal_heads FOR SELECT TO v2_owner\s+USING \(v2\.critique_attestation_reads\(scope_id, goal_id\)\)/u);
  assert.match(sql.slice(sql.indexOf('CREATE FUNCTION v2.critique_attestation_reads(')),
    /critique_verifier_ticket_reads\(target_scope\) AND v2\.critique_open_ticket\(target_scope, target_goal\)/u);
  // F-02: consume and record hold the pin row FOR SHARE until commit.
  const consume = sql.slice(sql.indexOf('CREATE FUNCTION v2.consume_critique_attestation('), sql.indexOf('CREATE POLICY critique_pin_enroll_read'));
  assert.match(consume, /FROM v2\.critique_verifier_pins p WHERE \(p\.environment_id, p\.pin_id\) = \(saved\.environment_id, saved\.pin_id\)\s+FOR SHARE;/u);
  const record = sql.slice(sql.indexOf('CREATE FUNCTION v2.record_critique_attestation('), sql.indexOf('CREATE FUNCTION v2.critique_attestation_candidate('));
  assert.match(record, /FROM v2\.critique_verifier_pins p WHERE [^;]* FOR SHARE;/u);
  // F-05: the SQL enroll entry itself refuses the Owner and worker key pins.
  const enroll = sql.slice(sql.indexOf('CREATE FUNCTION v2.enroll_critique_verifier_pin('), sql.indexOf('CREATE FUNCTION v2.revoke_critique_verifier_pin('));
  assert.match(enroll, /FROM v2\.g5_owner_key_pin o WHERE o\.spki_digest = key_hash/u);
  assert.match(enroll, /FROM v2\.g5_worker_key_pin w WHERE w\.spki_digest = key_hash/u);
  // F-01: every source carries the verifier's grants and their live state; the membership row joins the digest.
  const fence = sql.slice(sql.indexOf('CREATE FUNCTION v2.critique_evidence_fence('), sql.indexOf('CREATE FUNCTION v2.critique_envelope_roles('));
  assert.match(fence, /v2\.live_grant\(g\.scope_id, g\.grant_id, g\.revision, g\.revoke_epoch, verifier_actor, verifier_principal,/u);
  assert.match(fence, /JOIN v2\.grant_epochs e/u);
  assert.match(fence, /live_grants < 1 THEN\s+complete := false;/u);
  assert.match(fence, /'verifierMembership', verifier_member/u);
});
