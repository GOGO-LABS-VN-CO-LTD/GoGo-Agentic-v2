// #246 B3 (tgfull-design §2 rows "60 claim/export; 65 grants" and "65 record-verification → 80 publish", §4 P4):
// the verification leaf of DelegationEnvelopeV2 and its delegated consumer against PostgreSQL. The issuer service
// grants the leaf only for a live claim, reservation and epoch; the independent verifier's signed checks reach the
// unchanged publisher guard (v2.g5_publish_verified) only for the live leaf, the exact execution Run and the exact SHA.
import assert from 'node:assert/strict';
import { sign as signBytes, type KeyObject } from 'node:crypto';
import type { TestContext } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { delegatedVerificationProof, delegationVerificationIssueDigest, issuerProof } from '../../src/contracts/delegation-envelope.ts';
import { DelegationIssuer, enrollDelegationEnvelope } from '../../src/persistence/delegation.ts';
import { g5PublishVerified, ingestDelegatedVerification, ingestPilotVerification } from '../../src/persistence/g5-verification.ts';
import { transaction, withConnection } from '../../src/persistence/postgres.ts';
import { ownerSigned } from '../contracts/delegation-fixtures.ts';
import { delegationFixture, dodChecks, issuedLeaf, type Fixture } from './g5-delegation.ts';

const minute = 60_000;
type Goal = 'dlg-1' | 'dlg-2' | 'dlg-3' | 'dlg-4' | 'dlg-5' | 'dlg-6';
type VerificationResult = Awaited<ReturnType<DelegationIssuer['issueVerification']>>;

const verificationRows = (f: Fixture) => f.query(
  "SELECT count(*)::int AS n FROM v2.delegation_issuances WHERE kind='verification'").then(({ rows }) => Number(rows[0]?.n));
const verificationLeaf = (result: VerificationResult) => {
  assert.ok(result.status === 'issued' || result.status === 'historical', JSON.stringify(result));
  assert.equal(result.receipt.leaves.length, 1);
  assert.equal(result.receipt.leaves[0].kind, 'verification');
  return result.receipt.leaves[0].grant;
};

/** Activates the Goal, reserves its window, then claims and leases one task at epoch 1. */
async function leasedClaim(f: Fixture, goalId: Goal, taskId: string, claimId: string, leaseId: string, reserve = true) {
  if (reserve) {
    await f.activate(goalId);
    await f.issuer().reserve(f.reserveRequest(goalId));
  }
  await f.claim(goalId, taskId, claimId);
  await f.lease(goalId, taskId, claimId, leaseId, 1);
  return f.issueRequest(goalId, taskId, claimId, 1);
}

export async function delegationVerificationIssue(t: TestContext, fixture: (t: TestContext) => Promise<Fixture> = delegationFixture) {
  const f = await fixture(t);
  await f.enroll(f.envelopeV2());
  // A v2 envelope still issues the builder leaf through the B1a entry.
  const { issued } = await issuedLeaf(f, 'dlg-1', 'claim-v1', 'lease-v1');
  const request = f.issueRequest('dlg-1', 'build-task', 'claim-v1', 1);
  assert.equal(await verificationRows(f), 0);
  // Two issuer attestors race on the same live claim: one leaf, one receipt.
  const [one, two] = await Promise.all([f.issuer(0, f.issuerPools[0]).issueVerification(request),
    f.issuer(0, f.issuerPools[1]).issueVerification(request)]);
  assert.equal(one.status, 'issued');
  assert.equal(two.status, 'issued');
  assert.equal(canonicalDigest(one), canonicalDigest(two));
  assert.equal(await verificationRows(f), 1);
  const grant = verificationLeaf(one);
  assert.deepEqual(grant.grantee, f.verifier);
  assert.equal(grant.kind, 'direct');
  assert.equal(grant.delegationAllowed, false);
  assert.deepEqual({ action: grant.capability.action, purpose: grant.capability.purpose, exportAllowed: grant.capability.exportAllowed,
    kind: grant.capability.resource.kind, resourceId: grant.capability.resource.resourceId },
  { action: 'verify', purpose: 'verify', exportAllowed: false, kind: 'task', resourceId: 'build-task' });
  assert.ok(Date.parse(grant.expiresAt) - Date.parse(grant.issuedAt) <= 30 * minute);
  assert.match(grant.capability.capabilityId, /^g5-delegated-[0-9a-f]{64}$/u);
  assert.equal(one.status === 'issued' && one.receipt.executionRunId, 'exec-lease-v1');
  // Replay returns the committed receipt; the builder replay still returns the builder receipt.
  assert.deepEqual(await f.issuer().issueVerification(request), one);
  assert.equal(await verificationRows(f), 1);
  assert.deepEqual(await f.issuer().issue(request), issued);
  // The verification leaf is no metering authority: the builder-usage consumer does not know it.
  const execution = f.execution('dlg-1', 'build-task', 'claim-v1', 'lease-v1', 1, 'inv-verify-leaf');
  assert.match(await f.outcome(f.meter({ grantId: grant.grantId, revision: 1, revokeEpoch: 0 }, execution, 'dlg-1').reserve()),
    /delegation_leaf_unknown/u);

  // A v1 envelope still issues only builder usage.
  f.startEnvelope('v1-builder-only');
  await f.enroll(f.envelope());
  await issuedLeaf(f, 'dlg-2', 'claim-v1b', 'lease-v1b');
  await assert.rejects(f.issuer().issueVerification(f.issueRequest('dlg-2', 'build-task', 'claim-v1b', 1)),
    /delegation_verification_unavailable/u);
  assert.equal(await verificationRows(f), 1);
}

export async function delegationVerificationDenied(t: TestContext, fixture: (t: TestContext) => Promise<Fixture> = delegationFixture) {
  const f = await fixture(t);
  // The verifier must be its own principal: neither Node nor the SQL entry enrolls a verifier that is the builder.
  const builderSubject = f.config.identities.worker.subject;
  await assert.rejects(f.enroll(f.envelopeV2(undefined, undefined, { verifier: builderSubject })));
  const selfVerifying = f.envelopeV2(undefined, undefined, { verifier: builderSubject });
  const forged = ownerSigned(selfVerifying, f.ownerKey.privateKey);
  await assert.rejects(withConnection(f.provision, sql => transaction(sql, async tx => {
    await tx.query('SET LOCAL ROLE v2_provision');
    return tx.query('SELECT v2.enroll_delegation_envelope($1,$2,$3)', [forged.claims, forged.signature, f.ownerKeyDigest]);
  })), /delegation_enroll_denied/u);
  await assert.rejects(enrollDelegationEnvelope(f.provision, forged, f.config.rolePolicy));

  await f.enroll(f.envelopeV2());
  // Positive control through the same entry on the second task, then each denial on the build task.
  const control = await leasedClaim(f, 'dlg-3', 'second-task', 'claim-c3b', 'lease-c3b');
  verificationLeaf(await f.issuer().issueVerification(control));
  assert.equal(await verificationRows(f), 1);
  const request = await leasedClaim(f, 'dlg-3', 'build-task', 'claim-c3', 'lease-c3', false);
  // Wrong purpose pin: the verifier's qa-verify key cannot sign as the issuer, through Node or straight into SQL.
  const verifierAsIssuer = new DelegationIssuer(f.reader, f.verifierKeys[0], f.issuerPools[0]!, () => Promise.resolve({
    approvalId: f.runs['dlg-3'].approvalId, planDigest: f.runs['dlg-3'].planDigest, executionVerdict: 'eligible', target: f.target }));
  await assert.rejects(verifierAsIssuer.issueVerification(request), /delegation_issuer_key/u);
  const prepared = await f.issuer().prepareVerification(request);

  const wrongPin = issuerProof(delegationVerificationIssueDigest(prepared.bindingDigest, prepared.executionRunId, [prepared.leaves[0].grant]),
    f.verifierKeys[0]);
  await assert.rejects(withConnection(f.issuerPools[0]!, sql => sql.query('SELECT v2.issue_delegated_verification($1,$2,$3,$4)',
    [request, prepared.bindingDigest, prepared.leaves[0].grant, wrongPin])), /delegation_issuer_key/u);
  // Stale lease epoch.
  await assert.rejects(f.issuer().issueVerification({ ...request, leaseEpoch: 0 }), /delegation_claim_stale/u);
  // Kill: a gate close moves the kill epoch past the reservation, even after the gate reopens.
  await f.query('UPDATE v2.recovery_gate SET is_open=false');
  await f.query('UPDATE v2.recovery_gate SET is_open=true');
  await assert.rejects(f.issuer().issueVerification(request), /delegation_reservation_stale/u);
  assert.equal(await verificationRows(f), 1);
  // Past the prep window (a fresh reservation on the next goal, whose window then closes).
  f.startEnvelope('prep-window');
  await f.enroll(f.envelopeV2());
  const late = await leasedClaim(f, 'dlg-5', 'build-task', 'claim-c5', 'lease-c5');
  await f.expire('dlg-5');
  await assert.rejects(f.issuer().issueVerification(late), /delegation_window_closed/u);
  // Revoked envelope: no new leaf, and the earlier receipt reads back as historical, never issued.
  f.startEnvelope('revoked');
  await f.enroll(f.envelopeV2());
  const revoked = await leasedClaim(f, 'dlg-6', 'build-task', 'claim-c6', 'lease-c6');
  verificationLeaf(await f.issuer().issueVerification(revoked));
  await f.revoke(0);
  assert.equal((await f.issuer().issueVerification(revoked)).status, 'historical');
  const afterRevoke = await leasedClaim(f, 'dlg-6', 'second-task', 'claim-c6b', 'lease-c6b', false);
  await assert.rejects(f.issuer().issueVerification(afterRevoke), /delegation_unavailable/u);
  assert.equal(await verificationRows(f), 2);
}

export async function delegationVerificationPublish(t: TestContext, fixture: (t: TestContext) => Promise<Fixture> = delegationFixture) {
  const f = await fixture(t);
  assert.ok(f.verificationTx, 'the ingest login');
  const verificationTx = f.verificationTx;
  await f.enroll(f.envelopeV2());
  const goalId = 'dlg-4';
  const request = await leasedClaim(f, goalId, 'build-task', 'claim-p4', 'lease-p4');
  const grant = verificationLeaf(await f.issuer().issueVerification(request));
  // The second task's leaf, issued while its lease is held; used for the revoke case below.
  const secondRequest = await leasedClaim(f, goalId, 'second-task', 'claim-p4s', 'lease-p4s', false);
  const secondGrant = verificationLeaf(await f.issuer().issueVerification(secondRequest));
  const { scope, environmentId } = f.config;
  const run = f.runs[goalId];
  const path = { scope, goalId, planId: run.planId, taskId: 'build-task', executionRunId: 'exec-lease-p4' };
  const secondPath = { ...path, taskId: 'second-task', executionRunId: 'exec-lease-p4s' };
  const sha = 'f'.repeat(40);
  const otherSha = 'e'.repeat(40);
  const check = (verificationCheckId: string, overrides: Record<string, unknown> = {}) => ({
    action: 'record-delegated-verification' as const, environmentId,
    check: { path, verificationCheckId, exactRevision: sha, result: 'pass' as const, verifiedBy: f.verifier, grant,
      evidence: { evidenceId: 'qa-' + verificationCheckId, revision: 1, digest: canonicalDigest({ path, sha, verificationCheckId }) },
      ...overrides } });
  const sign = (claims: ReturnType<typeof check>, key: { privateKey: KeyObject; publicKey: KeyObject } = f.verifierKeys[0]) =>
    delegatedVerificationProof(claims, key);
  const ingest = (proof: unknown) => verificationTx(sql => ingestDelegatedVerification(proof, environmentId, run.goal, sql));
  const verified = (head = sha, target = path) => f.workerTx(null, sql => g5PublishVerified(sql, target, run.planDigest, head));
  const receipts = async () => Number((await f.query('SELECT count(*)::int AS n FROM v2.g5_verification_receipts')).rows[0]?.n);

  assert.equal(await verified(), false);
  // F-02: no ACK before the verified stop, none after the stop but before prepare, none for another SHA.
  await assert.rejects(ingest(sign(check(dodChecks[0]))), /grant_unavailable:delegated_not_stopped/u, 'before stop');
  await f.verifiedStop(goalId, 'build-task', 'claim-p4', 'lease-p4');
  await assert.rejects(ingest(sign(check(dodChecks[0]))), /grant_unavailable:delegated_not_prepared/u, 'before prepare');
  assert.equal(await receipts(), 0);
  await f.prepare(goalId, 'build-task', 'lease-p4', 1, sha);
  await assert.rejects(ingest(sign(check(dodChecks[0], { exactRevision: otherSha }))), /grant_unavailable:delegated_not_prepared/u, 'wrong SHA');
  assert.equal(await receipts(), 0);
  // The exact prepared SHA is acknowledged: the accepted control for every rejection below.
  assert.deepEqual(await ingest(sign(check(dodChecks[0]))), { path, verificationCheckId: dodChecks[0], exactRevision: sha });
  assert.equal(await receipts(), 1);
  // One check is missing: the guard stays closed.
  assert.equal(await verified(), false);
  for (const [name, proof] of Object.entries({
    issuerPin: sign(check(dodChecks[1]), f.issuerKeys[0]),
    unpinnedKey: sign(check(dodChecks[1]), f.verifierKeys[1]),
    otherRun: sign(check(dodChecks[1], { path: { ...path, executionRunId: 'exec-other' } })),
    otherSha: sign(check(dodChecks[1], { exactRevision: otherSha })),
    builderSigns: sign(check(dodChecks[1], { verifiedBy: f.config.identities.worker.subject })),
    widenedLeaf: sign(check(dodChecks[1], { grant: { ...grant, expiresAt: new Date(Date.parse(grant.expiresAt) + minute).toISOString() } })),
    tampered: { ...sign(check(dodChecks[1])), claims: check(dodChecks[1], { exactRevision: otherSha }) },
  })) {
    await assert.rejects(ingest(proof), Error, name);
  }
  // The Owner-signed path does not accept a delegated leaf (its capability names no Owner-signed issue claims).
  const ownerShaped = { ...check(dodChecks[1]), action: 'record-verification' as const };
  const ownerSignature = signBytes(null, Buffer.from(canonicalDigest(ownerShaped), 'ascii'), f.verifierKeys[0].privateKey).toString('base64url');
  await assert.rejects(verificationTx(sql => ingestPilotVerification({ claims: ownerShaped, signature: ownerSignature }, environmentId,
    f.config.policyDigest, run.goal, f.verifier, f.verifierKeys[0].publicKey, sql)), /verification_binding/u);
  assert.equal(await receipts(), 1);
  assert.equal(await verified(), false);

  // All checks pass at the exact prepared SHA: the guard opens, only for that SHA.
  await ingest(sign(check(dodChecks[1])));
  // Replay of a recorded check writes nothing new.
  await ingest(sign(check(dodChecks[1])));
  assert.equal(await receipts(), 2);
  assert.equal(await verified(), true);
  assert.equal(await verified(otherSha), false);

  // The second task, fully acknowledged at its own prepared SHA; revoking the envelope closes it and records nothing new.
  await f.verifiedStop(goalId, 'second-task', 'claim-p4s', 'lease-p4s');
  await f.prepare(goalId, 'second-task', 'lease-p4s', 1, sha);
  const second = (id: string) => sign({ ...check(id), check: { ...check(id).check, path: secondPath, grant: secondGrant } });
  for (const id of dodChecks) await ingest(second(id));
  assert.equal(await receipts(), 4);
  assert.equal(await verified(sha, secondPath), true);

  // F-03: the claim moves to a new lease epoch after the ACK. Same Run and SHA, the recorded receipts no longer count.
  await f.lease(goalId, 'build-task', 'claim-p4', 'lease-p4b', 2);
  assert.equal(await verified(), false);
  await assert.rejects(ingest(sign(check(dodChecks[0]))), /grant_unavailable:delegated_claim_stale/u, 'after epoch change');
  assert.equal(await verified(sha, secondPath), true);
  await f.revoke(0);
  assert.equal(await verified(sha, secondPath), false);
  await assert.rejects(ingest(second(dodChecks[0])));
  assert.equal(await receipts(), 4);
}
