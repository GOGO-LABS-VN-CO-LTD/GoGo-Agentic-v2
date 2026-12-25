import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { g5OwnerSpkiDigest } from '../../src/persistence/g5-owner-key.ts';
import { delegationEnvelope, delegationEnvelopeV2, ownerSigned, revokeDelegation } from './delegation-fixtures.ts';

// Loaded per test: before B1a each case fails on the missing schema, not on a file-level import crash.
const contract = () => import('../../src/contracts/delegation-envelope.ts');

const now = Date.parse('2026-12-24T03:00:00Z');
const minute = 60_000;
const owner = generateKeyPairSync('ed25519');
const scope = { version: 1, kind: 'organization', organizationId: 'org', workspaceId: 'ws', productId: 'app' } as const;
const input = {
  environmentId: 'pilot', policyDigest: 'b'.repeat(64), rolePolicyId: 'g5-macmini-pilot',
  ownerKeyDigest: g5OwnerSpkiDigest(owner.publicKey), scope,
  issuer: { actorId: 'g5-delegation-issuer', principalId: 'g5-delegation-issuer' },
  builder: { actorId: 'g5-worker', principalId: 'g5-worker' },
  now,
};
const claims = (overrides: Record<string, unknown> = {}) => delegationEnvelope(input, overrides);
type Envelope = ReturnType<typeof claims>;
const edit = (change: (envelope: Envelope) => void) => {
  const envelope = structuredClone(claims());
  change(envelope);
  return envelope;
};

void test('#246 delegation envelope v1 parses the kit limits and digests canonically', async () => {
  const { DelegationEnvelopeSchema, delegationEnvelopeDigest, delegationSigningBytes } = await contract();
  const parsed = DelegationEnvelopeSchema.parse(claims());
  assert.equal(delegationEnvelopeDigest(parsed), canonicalDigest(claims()));
  const reordered = Object.fromEntries(Object.entries(claims()).reverse());
  assert.equal(delegationEnvelopeDigest(DelegationEnvelopeSchema.parse(reordered)), delegationEnvelopeDigest(parsed));
  assert.deepEqual(delegationSigningBytes(parsed), Buffer.from(canonicalDigest(claims()), 'ascii'));
  assert.deepEqual(parsed.limits, { billingAccountId: 'pilot', costCenterId: 'pilot-builder', capUnit: 'usd_micros',
    totalCap: 20_000_000, windowCap: 10_000_000, windowCalls: 40, maxConcurrentRuns: 1, windowMinutes: 120,
    builderTtlMinutes: 1440 });
});

void test('#246 delegation envelope rejects unknown fields, unsorted or duplicate sets, wildcards and missing pins', async () => {
  const { DelegationEnvelopeSchema } = await contract();
  assert.equal(DelegationEnvelopeSchema.safeParse(claims()).success, true);
  const rejected: Record<string, unknown> = {
    unknownTop: { ...claims(), extra: true },
    unknownRole: edit(envelope => { Object.assign(envelope.roles[0]!, { admin: true }); }),
    unsortedRoles: edit(envelope => { envelope.roles.reverse(); }),
    duplicateRole: edit(envelope => { envelope.roles[1] = { ...envelope.roles[0]!, subject: input.issuer }; }),
    verificationIssuance: edit(envelope => { envelope.roles[1]!.operations.push('issue:verification'); }),
    duplicatePermission: edit(envelope => { envelope.target.permissions.read = ['contents', 'contents']; }),
    wildcardRepository: edit(envelope => { envelope.target.repositoryFullName = 'GOGO-LABS-VN-CO-LTD/*'; }),
    wildcardBase: edit(envelope => { envelope.target.baseRef = '*'; }),
    missingIssuerPin: edit(envelope => { Reflect.deleteProperty(envelope.roles[1]!, 'keyDigest'); }),
    missingOwnerPin: edit(envelope => { Reflect.deleteProperty(envelope, 'ownerKeyDigest'); }),
    missingRole: edit(envelope => { envelope.roles.splice(1, 1); }),
    missingLimit: edit(envelope => { Reflect.deleteProperty(envelope.limits, 'windowCalls'); }),
  };
  for (const [name, value] of Object.entries(rejected)) {
    assert.equal(DelegationEnvelopeSchema.safeParse(value).success, false, name);
  }
});

void test('#246 delegation authority issues only builder usage and isolates signer custody', async () => {
  const { DelegationEnvelopeSchema } = await contract();
  assert.equal(DelegationEnvelopeSchema.safeParse(claims()).success, true);
  const rejected: Record<string, unknown> = {
    issuerDelegates: edit(envelope => { envelope.roles[1]!.operations = ['delegate', 'issue:builder-usage', 'issue:verification']; }),
    issuerExports: edit(envelope => { envelope.roles[1]!.operations = ['export', 'issue:builder-usage']; }),
    issuerRoot: edit(envelope => { envelope.roles[1]!.operations = ['issue:root']; }),
    builderIssues: edit(envelope => { envelope.roles[0]!.operations = ['issue:builder-usage', 'metering:append']; }),
    issuerIsBuilder: edit(envelope => { envelope.roles[1]!.subject = input.builder; }),
    sharedCustody: edit(envelope => { envelope.roles[1]!.custodyRef = envelope.roles[0]!.custodyRef; }),
    sharedPin: edit(envelope => { envelope.roles[1]!.keyDigest = envelope.roles[0]!.keyDigest; }),
    ownerPinReused: edit(envelope => { envelope.roles[1]!.keyDigest = input.ownerKeyDigest; }),
    issuerOffHost: edit(envelope => { envelope.roles[1]!.location = 'macbook'; }),
  };
  for (const [name, value] of Object.entries(rejected)) {
    assert.equal(DelegationEnvelopeSchema.safeParse(value).success, false, name);
  }
});

void test('#246 delegation envelope limits stay within the kit window and the 30-day lifetime', async () => {
  const { DelegationEnvelopeSchema } = await contract();
  const notBefore = Date.parse(claims().notBefore);
  assert.equal(DelegationEnvelopeSchema.safeParse(claims({
    expiresAt: new Date(notBefore + 30 * 24 * 60 * minute).toISOString(),
    lifecycle: { ...claims().lifecycle, horizon: new Date(notBefore + 30 * 24 * 60 * minute).toISOString() },
  })).success, true);
  const limits = claims().limits;
  const rejected: Record<string, unknown> = {
    window: claims({ limits: { ...limits, windowMinutes: 121 } }),
    shortWindow: claims({ limits: { ...limits, windowMinutes: 29 } }),
    builderTtl: claims({ limits: { ...limits, builderTtlMinutes: 1441 } }),
    verificationTtl: claims({ limits: { ...limits, verificationTtlMinutes: 31 } }),
    concurrency: claims({ limits: { ...limits, maxConcurrentRuns: 2 } }),
    windowAboveTotal: claims({ limits: { ...limits, windowCap: limits.totalCap + 1 } }),
    fractionalCap: claims({ limits: { ...limits, totalCap: 1.5 } }),
    lifetime: claims({ expiresAt: new Date(notBefore + 30 * 24 * 60 * minute + 1).toISOString() }),
    inverted: claims({ expiresAt: claims().notBefore }),
    horizon: claims({ lifecycle: { ...claims().lifecycle, horizon: new Date(Date.parse(claims().expiresAt) + 1).toISOString() } }),
    renewal: claims({ lifecycle: { ...claims().lifecycle, renewal: 'any' } }),
    failOpen: claims({ lifecycle: { ...claims().lifecycle, failClosed: false } }),
    firstWithPrevious: claims({ previousDigest: 'c'.repeat(64) }),
    successorWithoutPrevious: claims({ revision: 2 }),
  };
  for (const [name, value] of Object.entries(rejected)) {
    assert.equal(DelegationEnvelopeSchema.safeParse(value).success, false, name);
  }
});

void test('#246 signed envelope and revoke verify only with the Owner key over the digest ASCII', async () => {
  const { SignedDelegationEnvelopeSchema, SignedDelegationRevokeSchema, verifyDelegationSignature } = await contract();
  const signed = SignedDelegationEnvelopeSchema.parse(ownerSigned(claims(), owner.privateKey));
  assert.equal(verifyDelegationSignature(signed, owner.publicKey), true);
  assert.equal(verifyDelegationSignature(signed, generateKeyPairSync('ed25519').publicKey), false);
  assert.equal(verifyDelegationSignature({ ...signed, claims: { ...signed.claims, revision: 1, deploymentId: 'other' } },
    owner.publicKey), false);
  const revoke = SignedDelegationRevokeSchema.parse(ownerSigned(revokeDelegation({ environmentId: 'pilot',
    activeDigest: canonicalDigest(claims()), expectedEpoch: 0, now }), owner.privateKey));
  assert.equal(verifyDelegationSignature(revoke, owner.publicKey), true);
  assert.equal(verifyDelegationSignature({ ...revoke, claims: { ...revoke.claims, expectedEpoch: 1 } }, owner.publicKey), false);
});

void test('#246 revoke claims bind environment, active digest, expected epoch and command for at most five minutes', async () => {
  const { DelegationRevokeSchema } = await contract();
  const base = { environmentId: 'pilot', activeDigest: canonicalDigest(claims()), expectedEpoch: 0, now };
  assert.equal(DelegationRevokeSchema.safeParse(revokeDelegation(base)).success, true);
  for (const [name, value] of Object.entries({
    epoch: revokeDelegation({ ...base, expectedEpoch: -1 }),
    unknown: revokeDelegation(base, { reason: 'x' }),
    digest: revokeDelegation(base, { activeDigest: 'nope' }),
    action: revokeDelegation(base, { action: 'enroll-delegation' }),
    ttl: revokeDelegation(base, { expiresAt: new Date(now + 5 * minute).toISOString() }),
  })) assert.equal(DelegationRevokeSchema.safeParse(value).success, false, name);
});

void test('#246 issuer requests carry refs only; reserve names the Run, issue names the claim apart', async () => {
  const { DelegationReserveRequestSchema, DelegationIssueRequestSchema } = await contract();
  const { pilotDelegationDecision } = await import('../../src/persistence/delegation.ts');
  const { recordOwnerDecision } = await import('../../src/contracts/admission.ts');
  const { authenticate, callback, decisionAuthority, planAuthority } = await import('./fixtures.ts');
  const { g5Repo, g5Target } = await import('../../src/execution/g5-installation.ts');
  const live = planAuthority();
  const approval = recordOwnerDecision(authenticate('owner'), callback(live), decisionAuthority(live));
  const target = { repositoryId: g5Repo.id, repositoryFullName: g5Repo.full_name, installationId: g5Target.installationId,
    alias: 'repo-1', baseRef: 'refs/heads/main', baseRevision: 'a'.repeat(40) };
  const decision = pilotDelegationDecision(() => Promise.resolve({ plan: live.plan, approval }), (goal, plan, bound) => {
    assert.deepEqual([goal, plan, bound], [live.plan.path, live.plan, approval]);
    return Promise.resolve('queued');
  }, () => Promise.resolve(target));
  assert.equal((await decision(live.plan.path)).executionVerdict, 'queued');
  await assert.rejects(decision({ ...live.plan.path, goalId: 'another-goal' }), /delegation_approval_stale/u);
  live.plan = { ...live.plan, risk: 'high' };
  await assert.rejects(decision(live.plan.path), /delegation_approval_stale/u);
  const reference = { environmentId: 'pilot', envelopeId: 'pilot-delegation', logicalRunId: 'goal-wf', windowPurpose: 'run',
    generation: 0, goal: { scope, goalId: 'goal' } };
  const reserve = reference;
  const issue = { ...reference, taskId: 'task', claimRequestId: 'claim-1', leaseEpoch: 0 };
  assert.equal(DelegationReserveRequestSchema.safeParse(reserve).success, true);
  assert.equal(DelegationReserveRequestSchema.safeParse({ ...reserve, executionVerdict: 'confirm_run' }).success, false);
  assert.equal(DelegationIssueRequestSchema.safeParse(issue).success, true);
  const reserveRejected: Record<string, unknown> = {
    verdict: { ...reserve, executionVerdict: 'run' }, amount: { ...reserve, windowCap: 1 },
    purpose: { ...reserve, windowPurpose: 'planning' }, claim: { ...reserve, claimRequestId: 'claim-1' },
  };
  for (const [name, value] of Object.entries(reserveRejected)) assert.equal(DelegationReserveRequestSchema.safeParse(value).success, false, name);
  const without = (key: string) => Object.fromEntries(Object.entries(issue).filter(([name]) => name !== key));
  const noClaim = without('claimRequestId');
  const noEpoch = without('leaseEpoch');
  const issueRejected: Record<string, unknown> = {
    noClaim, noEpoch, negativeEpoch: { ...issue, leaseEpoch: -1 }, verdict: { ...issue, executionVerdict: 'eligible' },
    expiry: { ...issue, expiresAt: new Date(now).toISOString() }, grantee: { ...issue, grantee: input.builder },
  };
  for (const [name, value] of Object.entries(issueRejected)) assert.equal(DelegationIssueRequestSchema.safeParse(value).success, false, name);
});

void test('#246 issuer proof binds the pinned key to one digest', async () => {
  const { issuerProof, verifyIssuerProof, delegationReserveDigest, IssuerProofSchema } = await contract();
  const issuer = generateKeyPairSync('ed25519');
  const pin = createHash('sha256').update(issuer.publicKey.export({ format: 'der', type: 'spki' })).digest('hex');
  const digest = delegationReserveDigest({ environmentId: 'pilot', envelopeId: 'pilot-delegation', logicalRunId: 'goal-wf',
    windowPurpose: 'run', generation: 0, goal: { scope, goalId: 'goal' }, approvalId: 'approval', planDigest: 'a'.repeat(64), target: {}, executionVerdict: 'eligible' });
  const proof = IssuerProofSchema.parse(issuerProof(digest, issuer));
  assert.equal(verifyIssuerProof(digest, proof, pin), true, 'positive control');
  assert.equal(verifyIssuerProof('c'.repeat(64), proof, pin), false, 'other digest');
  const rotated = generateKeyPairSync('ed25519');
  assert.equal(verifyIssuerProof(digest, issuerProof(digest, rotated), pin), false, 'key the envelope does not pin');
  assert.equal(verifyIssuerProof(digest, { ...proof, signature: issuerProof(digest, rotated).signature }, pin), false, 'pinned SPKI, other signer');
  assert.equal(verifyIssuerProof(digest, { ...proof, spki: 'AAAA' }, pin), false, 'garbage SPKI');
});

// A fake metering transaction: records statements and answers the consumer check the way PostgreSQL would.
function meteringFake(check: unknown) {
  const statements: string[] = [];
  const sql = { query: (statement: string) => {
    statements.push(statement);
    if (statement.includes('v2.delegated_usage_check')) return Promise.resolve({ rows: [{ result: check }], rowCount: 1 });
    return Promise.resolve({ rows: [], rowCount: 0 });
  } };
  const gateCalls: string[] = [];
  const gate = { authorizeIn: () => { gateCalls.push('authorize'); return Promise.reject(new Error('gate_reached')); },
    checkIn: () => { gateCalls.push('check'); return Promise.reject(new Error('gate_reached')); } };
  const principals = { transactions: { run: (_context: unknown, _binding: unknown, work: (tx: typeof sql) => Promise<unknown>) => work(sql) } };
  return { statements, gateCalls, gate, principals };
}

void test('#246 builder usage checks a delegated leaf against the execution request before the policy gate', async () => {
  const { builderUsage } = await import('../../src/execution/internal/builder-usage.ts');
  const { issuerProof } = await contract();
  const issuer = generateKeyPairSync('ed25519');
  const pin = createHash('sha256').update(issuer.publicKey.export({ format: 'der', type: 'spki' })).digest('hex');
  const goal = { scope, goalId: 'goal' };
  const request = { version: 2, path: { ...goal, planId: 'plan', taskId: 'task', executionRunId: 'run' }, planDigest: 'd'.repeat(64),
    scopeEpoch: 1, approvalId: 'approval', claimRequestId: 'claim-1', invocationId: 'inv-1', attemptId: 'att', reservationId: 'res',
    provider: 'codex', role: 'builder', sessionId: 'session', repositoryId: 'repo-1', worktreeId: 'wt', leaseId: 'lease', leaseEpoch: 1,
    operation: 'run' };
  const model = { provider: 'codex', family: 'gpt', model: 'gpt-6.2-sol' };
  const run = async (grantId: string, check: unknown) => {
    const fake = meteringFake(check);
    const usage = builderUsage(fake.principals as never, fake.gate as never, {} as never, request as never, model,
      { path: goal, billingAccountId: 'pilot', costCenterId: 'pilot-builder', grant: { grantId, revision: 1, revokeEpoch: 0 } });
    const outcome = await usage.reserve().then(() => 'ok', (error: Error) => error.message);
    return { outcome, checked: fake.statements.some(s => s.includes('v2.delegated_usage_check')), gate: fake.gateCalls };
  };
  // A stock grant never reaches the delegation check.
  assert.deepEqual(await run('g5-pilot-usage', { ok: false, reason: 'unused' }), { outcome: 'gate_reached', checked: false, gate: ['authorize'] });
  // A refused binding stops before the gate, for the SQL's reason.
  for (const reason of ['delegation_leaf_other_claim', 'delegation_lease_inactive', 'delegation_approval_stale', 'delegation_leaf_inactive']) {
    assert.deepEqual(await run('dlg-' + 'a'.repeat(64), { ok: false, reason }), { outcome: reason, checked: true, gate: [] }, reason);
  }
  // A current binding with valid issuer proofs goes on to the stock gate (positive control); a bad proof does not.
  const row = (digest: string, key = issuer) => ({ digest, spki: key.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
    signature: issuerProof(digest, key).signature });
  const ok = { ok: true, keyDigest: pin, reservation: row('a'.repeat(64)), issuance: row('b'.repeat(64)) };
  assert.deepEqual(await run('dlg-' + 'a'.repeat(64), ok), { outcome: 'gate_reached', checked: true, gate: ['authorize'] });
  const forged = { ...ok, issuance: { ...ok.issuance, signature: issuerProof('c'.repeat(64), issuer).signature } };
  assert.deepEqual(await run('dlg-' + 'a'.repeat(64), forged), { outcome: 'delegation_issuer_proof', checked: true, gate: [] });
  const other = generateKeyPairSync('ed25519');
  assert.deepEqual(await run('dlg-' + 'a'.repeat(64), { ...ok, reservation: row('a'.repeat(64), other) }),
    { outcome: 'delegation_issuer_proof', checked: true, gate: [] });
});

void test('#246 leaf TTL clamps to the claim, the prep window, the envelope and the kind maximum', async () => {
  const { clampLeafExpiry } = await contract();
  const at = (offset: number) => new Date(now + offset).toISOString();
  const bounds = { now: at(0), envelopeExpiresAt: at(7 * 24 * 60 * minute), horizon: at(7 * 24 * 60 * minute),
    windowEndsAt: at(12 * minute), claimExpiresAt: at(8 * minute), builderTtlMinutes: 1440 };
  // Design §6 row 3: 12 minutes of prep window and 8 minutes of claim leave at most 8 minutes.
  assert.equal(clampLeafExpiry(bounds), at(8 * minute));
  const long = { ...bounds, windowEndsAt: at(120 * minute), claimExpiresAt: at(100 * minute) };
  assert.equal(clampLeafExpiry(long), at(100 * minute));
  assert.equal(clampLeafExpiry({ ...long, claimExpiresAt: null, windowEndsAt: at(120 * minute),
    builderTtlMinutes: 60 }), at(60 * minute));
  assert.equal(clampLeafExpiry({ ...long, envelopeExpiresAt: at(5 * minute) }), at(5 * minute));
  assert.equal(clampLeafExpiry({ ...long, horizon: at(3 * minute) }), at(3 * minute));
  assert.equal(clampLeafExpiry({ ...bounds, claimExpiresAt: at(0) }), null);
  assert.equal(clampLeafExpiry({ ...bounds, windowEndsAt: at(-minute) }), null);
  assert.throws(() => clampLeafExpiry({ ...bounds, builderTtlMinutes: 1441 }));
});

// #246 B3: envelope v2 and the delegated verification leaf (tgfull-design §2 rows 60/65, §4 P4).
const verifierSubject = { actorId: 'g5-qa-verifier', principalId: 'g5-qa-verifier' };
const claimsV2 = (overrides: Record<string, unknown> = {}) => delegationEnvelopeV2({ ...input, verifier: verifierSubject }, overrides);
type EnvelopeV2 = ReturnType<typeof claimsV2>;
const editV2 = (change: (envelope: EnvelopeV2) => void) => {
  const envelope = structuredClone(claimsV2());
  change(envelope);
  return envelope;
};

void test('#246/B3 envelope v2 adds the qa-verify verifier pin; v1 stays builder-only and unchanged', async () => {
  const { DelegationEnvelopeSchema, DelegationEnvelopeV2Schema, SignedDelegationEnvelopeAnySchema, delegationEnvelopeDigest } = await contract();
  const parsed = DelegationEnvelopeV2Schema.parse(claimsV2());
  assert.equal(delegationEnvelopeDigest(parsed), canonicalDigest(claimsV2()));
  assert.equal(parsed.limits.verifierTtlMinutes, 30);
  assert.deepEqual(parsed.roles.map(role => [role.role, role.purpose, role.operations.join()]), [
    ['builder', 'build', 'metering:append'], ['issuer', 'delegation-issue', 'issue:builder-usage,issue:verification'],
    ['verifier', 'qa-verify', 'verification:record']]);
  // Neither version parses as the other, and the v1 digest is the B1a digest.
  assert.equal(DelegationEnvelopeSchema.safeParse(claimsV2()).success, false);
  assert.equal(DelegationEnvelopeV2Schema.safeParse(claims()).success, false);
  assert.equal(delegationEnvelopeDigest(DelegationEnvelopeSchema.parse(claims())), canonicalDigest(claims()));
  for (const value of [claims(), claimsV2()]) {
    assert.equal(SignedDelegationEnvelopeAnySchema.parse(ownerSigned(value, owner.privateKey)).claims.version, value.version);
  }
});

void test('#246/B3 envelope v2 rejects a verifier that is the builder or issuer, reuses a pin or custody, or pins another purpose', async () => {
  const { DelegationEnvelopeV2Schema } = await contract();
  assert.equal(DelegationEnvelopeV2Schema.safeParse(claimsV2()).success, true);
  const rejected: Record<string, unknown> = {
    verifierIsBuilder: editV2(envelope => { envelope.roles[2]!.subject = input.builder; }),
    verifierIsIssuer: editV2(envelope => { envelope.roles[2]!.subject = input.issuer; }),
    verifierBuilderPin: editV2(envelope => { envelope.roles[2]!.keyDigest = envelope.roles[0]!.keyDigest; }),
    verifierIssuerPin: editV2(envelope => { envelope.roles[2]!.keyDigest = envelope.roles[1]!.keyDigest; }),
    verifierOwnerPin: editV2(envelope => { envelope.roles[2]!.keyDigest = input.ownerKeyDigest; }),
    verifierSharedCustody: editV2(envelope => { envelope.roles[2]!.custodyRef = envelope.roles[0]!.custodyRef; }),
    verifierAttestPurpose: editV2(envelope => { envelope.roles[2]!.purpose = 'attempt-attest'; }),
    builderQaPurpose: editV2(envelope => { envelope.roles[0]!.purpose = 'qa-verify'; }),
    verifierIssues: editV2(envelope => { envelope.roles[2]!.operations = ['issue:verification', 'verification:record']; }),
    issuerWithoutVerification: editV2(envelope => { envelope.roles[1]!.operations = ['issue:builder-usage']; }),
    missingVerifier: editV2(envelope => { envelope.roles.splice(2, 1); }),
    verifierOffHost: editV2(envelope => { envelope.roles[2]!.location = 'macbook'; }),
    verifierTtlOver30: editV2(envelope => { envelope.limits.verifierTtlMinutes = 31; }),
    verifierTtlMissing: editV2(envelope => { Reflect.deleteProperty(envelope.limits, 'verifierTtlMinutes'); }),
    v1Action: editV2(envelope => { Object.assign(envelope, { action: 'revoke-delegation' }); }),
  };
  for (const [name, value] of Object.entries(rejected)) {
    assert.equal(DelegationEnvelopeV2Schema.safeParse(value).success, false, name);
  }
});

void test('#246/B3 verification leaf TTL is at most 30 minutes and never past the prep window, claim or envelope', async () => {
  const { clampVerificationExpiry } = await contract();
  const at = (offset: number) => new Date(now + offset).toISOString();
  const bounds = { now: at(0), envelopeExpiresAt: at(7 * 24 * 60 * minute), horizon: at(7 * 24 * 60 * minute),
    windowEndsAt: at(120 * minute), claimExpiresAt: at(100 * minute), verifierTtlMinutes: 30 };
  assert.equal(clampVerificationExpiry(bounds), at(30 * minute));
  assert.equal(clampVerificationExpiry({ ...bounds, verifierTtlMinutes: 10 }), at(10 * minute));
  assert.equal(clampVerificationExpiry({ ...bounds, windowEndsAt: at(12 * minute) }), at(12 * minute));
  assert.equal(clampVerificationExpiry({ ...bounds, claimExpiresAt: at(8 * minute) }), at(8 * minute));
  assert.equal(clampVerificationExpiry({ ...bounds, envelopeExpiresAt: at(5 * minute) }), at(5 * minute));
  assert.equal(clampVerificationExpiry({ ...bounds, horizon: at(3 * minute) }), at(3 * minute));
  assert.equal(clampVerificationExpiry({ ...bounds, windowEndsAt: at(-minute) }), null);
  assert.equal(clampVerificationExpiry({ ...bounds, claimExpiresAt: at(0) }), null);
  assert.throws(() => clampVerificationExpiry({ ...bounds, verifierTtlMinutes: 31 }));
  assert.throws(() => clampVerificationExpiry({ ...bounds, claimExpiresAt: null as unknown as string }));
});

void test('#246/B3 delegated verification claims carry their own action and verify only against the verifier pin', async () => {
  const { DelegatedVerificationSchema, delegatedVerificationProof, verifyDelegatedVerification } = await contract();
  const verifierKey = generateKeyPairSync('ed25519');
  const issuerKey = generateKeyPairSync('ed25519');
  const pin = createHash('sha256').update(verifierKey.publicKey.export({ format: 'der', type: 'spki' })).digest('hex');
  const path = { scope, goalId: 'g', planId: 'p', taskId: 't', executionRunId: 'exec-1' };
  const leafGrant = { version: 1, kind: 'direct', grantId: 'dlg-' + 'a'.repeat(64), revision: 1, revokeEpoch: 0,
    policyVersion: 'g5-macmini-pilot', grantor: input.issuer, grantee: verifierSubject, granteeScope: scope,
    issuedAt: new Date(now).toISOString(), expiresAt: new Date(now + 30 * minute).toISOString(), delegationAllowed: false,
    capability: { version: 1, capabilityId: 'g5-delegated-' + 'b'.repeat(64), action: 'verify', purpose: 'verify',
      exportAllowed: false, resource: { kind: 'task', scope, resourceId: 't' } } };
  const claimsValue = { action: 'record-delegated-verification', environmentId: 'pilot', check: { path, verificationCheckId: 'check-diff',
    exactRevision: 'c'.repeat(40), result: 'pass', verifiedBy: verifierSubject, grant: leafGrant,
    evidence: { evidenceId: 'diff', revision: 1, digest: 'd'.repeat(64) } } };
  const proof = delegatedVerificationProof(DelegatedVerificationSchema.parse(claimsValue), verifierKey);
  assert.equal(verifyDelegatedVerification(proof, pin), true);
  assert.equal(verifyDelegatedVerification(delegatedVerificationProof(DelegatedVerificationSchema.parse(claimsValue), issuerKey), pin), false);
  assert.equal(verifyDelegatedVerification({ ...proof, claims: { ...proof.claims, check: { ...proof.claims.check,
    exactRevision: 'e'.repeat(40) } } }, pin), false);
  // The Owner-signed action is not a delegated verification, and a failed check is not recorded.
  assert.equal(DelegatedVerificationSchema.safeParse({ ...claimsValue, action: 'record-verification' }).success, false);
  assert.equal(DelegatedVerificationSchema.safeParse({ ...claimsValue, check: { ...claimsValue.check, result: 'fail' } }).success, false);
});
