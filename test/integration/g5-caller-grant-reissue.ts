import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { dirname } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import type { TestContext } from 'node:test';
import { promisify } from 'node:util';
import { z } from 'zod';
import {
  callerGrantReissueBytes, CallerGrantReissueReceiptSchema, type CallerGrantReissueClaims,
} from '../../src/contracts/caller-grant-reissue.ts';
import { planDigest } from '../../src/contracts/digests.ts';
import { digest, id, revision } from '../../src/contracts/scope.ts';
import { goalKey } from '../../src/persistence/commands.ts';
import { withConnection } from '../../src/persistence/postgres.ts';
import { admittedSuccessorSchema, seedEmptyPublishLedger } from '../fixtures/g5-claim-successor.ts';
import type { TransitionFixture } from './g5-deployment-transition.ts';
import { pilotArtifactSigner } from './g5-pilot.ts';

const exec = promisify(execFile);

type ReissueFixture = TransitionFixture & {
  mode: 'caller-resume' | 'caller-proofs';
  predecessor: string;
  predecessors: CallerGrantReissueClaims['predecessors'];
  rootIds: string[];
  checkpointBefore: unknown;
  fromCustody: { custodyPath: string; checksum: string };
  setCustody(path: string, digest: string): void;
  modelCalls(): Promise<string>;
};

export async function exerciseCallerGrantReissue(t: TestContext, fixture: ReissueFixture) {
  const { target, admin, file, configCli, plan, approvalId, logicalRunId, ownerKey, predecessor, predecessors, fromCustody } = fixture;
  const [scope, goalId] = goalKey(plan.path);
  const settings = target.dispatch!;
  const cli = (verb: string, ...args: string[]) => configCli(target, verb, ...args);
  const query = (statement: string, parameters: unknown[] = []) => withConnection(admin, sql => sql.query(statement, parameters));
  const callerIds = Object.values(predecessors).map(ref => ref.grantId);
  const historicalIds = [...callerIds, ...fixture.rootIds];
  const { rows: [expiry] } = await query(`SELECT count(*)::int AS total,
    count(*) FILTER (WHERE expires_at<=clock_timestamp())::int AS expired
    FROM v2.grants WHERE scope_id=$1 AND grant_id=ANY($2::text[])`, [scope, historicalIds]);
  assert.deepEqual(expiry, { total: 5, expired: 5 });
  assert.equal(plan.revision, 2);
  const snapshot = async () => ({
    roots: (await query('SELECT * FROM v2.grants WHERE scope_id=$1 AND grant_id=ANY($2::text[]) ORDER BY grant_id',
      [scope, historicalIds])).rows,
    plan: (await query('SELECT * FROM v2.plan_versions WHERE (scope_id,goal_id)=($1,$2)', [scope, goalId])).rows,
    approval: (await query('SELECT * FROM v2.approvals WHERE (scope_id,goal_id)=($1,$2)', [scope, goalId])).rows,
    calls: await fixture.modelCalls(),
  });
  const baseline = await snapshot();
  const grantCounts = z.object({ grants: revision, epochs: revision, receipts: revision });
  const readCounts = async () => grantCounts.parse((await query(`SELECT
    (SELECT count(*)::int FROM v2.grants WHERE scope_id=$1) AS grants,
    (SELECT count(*)::int FROM v2.grant_epochs WHERE scope_id=$1) AS epochs,
    (SELECT count(*)::int FROM v2.caller_grant_reissue_receipts WHERE scope_id=$1) AS receipts`, [scope])).rows[0]);
  const empty = { grants: 0, epochs: 0, receipts: 0 };

  const ownerPrivate = await file('reissue-owner.key', ownerKey.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  const ownerPublic = await file('reissue-owner.pub', ownerKey.publicKey.export({ type: 'spki', format: 'pem' }));
  const signer = pilotArtifactSigner(dirname(ownerPrivate), ownerPrivate, ownerPublic, t.signal);
  const signedRenewal = async (kind: 'approval' | 'agent' | 'repository') => signer('renew', kind,
    await cli('renew-export', goalId, kind, 'new-' + kind, 'renew-' + kind, 'renew-nonce-' + kind, '1200'));
  let approvalRenewal: string | undefined;
  if (fixture.mode === 'caller-resume') {
    fixture.setCustody(fromCustody.custodyPath, fromCustody.checksum);
    await assert.rejects(cli('resume-checkpoint', goalId), /BLOCKED grant_lookup/u);
    await fixture.prepareTargetCustody();
    approvalRenewal = await signedRenewal('approval');
    const expectDenial = async (operation: keyof typeof predecessors, verb: string, ...args: string[]) => {
      let decisionId: string | undefined;
      let denial: unknown;
      await assert.rejects(cli(verb, goalId, ...args), (error: { stderr?: string }) => {
        denial = error;
        decisionId = /^denied ([0-9a-f]{64})$/mu.exec(error.stderr ?? '')?.[1];
        return Boolean(decisionId);
      });
      assert.deepEqual((await query(`SELECT operation,code,outcome,grant_id FROM v2.policy_decisions WHERE decision_id=$1`, [decisionId])).rows,
        [{ operation, code: 'grant_invalid_or_expired', outcome: 'deny', grant_id: predecessors[operation].grantId }]);
      return denial;
    };
    await expectDenial('goal.control.owner', 'renew', approvalRenewal);
    const checkpointDenied = await expectDenial('goal.read', 'resume-checkpoint');
    t.diagnostic('RED via production wrapper: FROM → grant_lookup, renew and resume-checkpoint → grant_invalid_or_expired');
    if (process.env.G5_TEST_CALLER_REISSUE_FAIL_BEFORE === '1') throw checkpointDenied;
  }

  const beforeCounts = await readCounts();
  assert.equal(beforeCounts.receipts, 0);
  const counts = async () => {
    const current = await readCounts();
    return { grants: current.grants - beforeCounts.grants, epochs: current.epochs - beforeCounts.epochs,
      receipts: current.receipts - beforeCounts.receipts };
  };

  const head = z.object({ workflow_lineage: z.uuid(), generation: revision, transition: digest, now: z.date() })
    .parse((await query(`SELECT h.workflow_lineage,h.recovery_generation::int AS generation,r.receipt_id AS transition,
      clock_timestamp() AS now FROM v2.goal_heads h CROSS JOIN v2.deployment_transition_receipts r
      WHERE (h.scope_id,h.goal_id)=($1,$2)`, [scope, goalId])).rows[0]);
  const claims: CallerGrantReissueClaims = {
    version: 1, action: 'reissue-caller-grants', environmentId: target.environmentId, policyDigest: target.policyDigest,
    transitionReceiptId: head.transition, owner: target.identities.owner.subject, ownerEpoch: target.identities.owner.epoch,
    path: plan.path, runId: settings.runId, logicalRunId, workflowLineage: head.workflow_lineage,
    expectedGeneration: head.generation, planDigest: planDigest(plan), approvalId, predecessors,
    nonce: 'reissue-454', issuedAt: head.now.toISOString(), expiresAt: new Date(head.now.getTime() + 14 * 60_000).toISOString(),
  };
  const proof = await signer('reissue-caller-grants', 'reissue', claims);
  const submit = (input = proof) => cli('reissue-caller-grants', goalId, input);
  if (fixture.mode === 'caller-proofs') {
    const reject = async (input: string, reason: string) => {
      await assert.rejects(submit(input), new RegExp('BLOCKED ' + reason, 'u'));
      assert.deepEqual(await counts(), empty);
    };
    for (const [updates, reason] of [
      [{ path: { ...claims.path, goalId: 'other-goal' } }, 'caller_reissue_binding'],
      [{ workflowLineage: '614776bd-c42a-4cfb-a2bf-268a8545f65f' }, 'caller_reissue_goal_head'],
      [{ expectedGeneration: claims.expectedGeneration + 1 }, 'caller_reissue_goal_head'],
      [{ approvalId: approvalId + '-other' }, 'caller_reissue_plan_approval'],
      [{ policyDigest: 'f'.repeat(64) }, 'caller_reissue_binding'],
      [{ transitionReceiptId: 'f'.repeat(64) }, 'caller_reissue_transition'],
      [{ owner: { actorId: 'another-owner', principalId: 'another-owner' } }, 'caller_reissue_owner'],
      [{ predecessors: { ...predecessors, 'goal.control.owner': { ...predecessors['goal.control.owner'],
        grantId: fixture.rootIds[0]! } } }, 'caller_reissue_predecessor'],
    ] as const) {
      await reject(await signer('reissue-caller-grants', 'negative', { ...claims, ...updates }), reason);
    }
    const rawProof = async (name: string, payload: CallerGrantReissueClaims, key = ownerKey.privateKey) => file(name, JSON.stringify({
      claims: payload, signature: sign(null, callerGrantReissueBytes(payload), key).toString('base64url'),
    }));
    await reject(await rawProof('wrong-signature.json', claims, generateKeyPairSync('ed25519').privateKey), 'caller_reissue_signature');
    await reject(await rawProof('expired-reissue.json', { ...claims, issuedAt: '2000-01-01T00:00:00.000Z',
      expiresAt: '2000-01-01T00:05:00.000Z' }), 'caller_reissue_expired');

    // Fail the durable append after both grant inserts, then retry the same proof.
    await query(`CREATE FUNCTION public.fail_caller_reissue_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN RAISE EXCEPTION 'fixture reissue receipt failure'; END $$;
      CREATE TRIGGER fail_caller_reissue_receipt BEFORE INSERT ON v2.caller_grant_reissue_receipts
      FOR EACH ROW EXECUTE FUNCTION public.fail_caller_reissue_receipt()`);
    try { await reject(proof, 'caller_reissue_failed'); }
    finally { await query('DROP TRIGGER fail_caller_reissue_receipt ON v2.caller_grant_reissue_receipts'); }
  }
  assert.deepEqual(await counts(), empty);
  const [first, second] = await Promise.all([submit(), submit()]);
  const receipt = CallerGrantReissueReceiptSchema.parse(first);
  assert.equal(receipt.claims.approvalId, approvalId);
  assert.deepEqual(first, second);
  assert.deepEqual(await submit(), receipt);
  const committed = { grants: 2, epochs: 2, receipts: 1 };
  assert.deepEqual(await counts(), committed);
  assert.deepEqual((await query('SELECT body FROM v2.caller_grant_reissue_receipts WHERE scope_id=$1', [scope])).rows, [{ body: receipt }]);
  if (fixture.mode === 'caller-proofs') {
    const nonceConflict = await signer('reissue-caller-grants', 'nonce-conflict', { ...claims,
      expiresAt: new Date(Date.parse(claims.expiresAt) - 1000).toISOString() });
    await assert.rejects(submit(nonceConflict), /BLOCKED caller_reissue_nonce_conflict/u);
    const spent = await signer('reissue-caller-grants', 'spent', { ...claims, nonce: 'reissue-other-nonce' });
    await assert.rejects(submit(spent), /BLOCKED caller_reissue_predecessor_spent/u);
    assert.deepEqual(await counts(), committed);
    assert.deepEqual(await snapshot(), baseline);
    t.diagnostic(JSON.stringify({ proofDigest: receipt.proofDigest, predecessors, successors: receipt.successors, ...committed }));
    return;
  }

  const configFile = await file('custody-to-config.json', JSON.stringify(target));
  const receiptFile = await file('caller-reissue-receipt.json', JSON.stringify(receipt));
  const kit = (verb: string, ...args: string[]) => exec('/bin/sh', ['deploy/g5/host/g5-custody-to.sh',
    verb, configFile, fromCustody.custodyPath, fromCustody.checksum, receiptFile, ...args], { signal: t.signal });
  const proposal = z.object({ planDigest: digest }).parse(JSON.parse((await kit('propose')).stdout));
  const install = await kit('install', proposal.planDigest);
  const exports = /^export G5_APPROVED_CUSTODY_PLAN='([^']+)'\nexport G5_APPROVED_CUSTODY_DIGEST='([0-9a-f]{64})'\n$/u.exec(install.stdout);
  assert.ok(exports?.[1] && exports[2]);
  fixture.setCustody(exports[1], exports[2]);

  await fixture.withProjection(target, async () => {
    for (const kind of ['approval', 'agent', 'repository'] as const) {
      const renewed = z.object({ event: z.object({ sequence: revision }) }).parse(await cli('renew', goalId,
        kind === 'approval' && approvalRenewal ? approvalRenewal : await signedRenewal(kind)));
      const signal = AbortSignal.any([t.signal, AbortSignal.timeout(15_000)]);
      const projected = () => query(`SELECT 1 FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)
        AND sequence=workflow_sequence AND workflow_sequence >= $3`, [scope, goalId, renewed.event.sequence]);
      while (!(await projected()).rowCount) await delay(50, undefined, { signal });
    }
  });
  const checkpoint = z.object({ digest, manifest: z.object({ logicalRunId: id, claimRequestId: id, approvalId: id, planDigest: digest }),
    projection: z.object({ expectedGeneration: revision, resumeFrom: z.literal('claim_successor') }) });
  const ready = checkpoint.parse(await cli('resume-checkpoint', goalId));
  assert.deepEqual(ready.manifest, checkpoint.parse(fixture.checkpointBefore).manifest);
  assert.deepEqual(ready.projection, checkpoint.parse(fixture.checkpointBefore).projection);
  seedEmptyPublishLedger(settings.attempt!.ledgerPath);
  const resumed = admittedSuccessorSchema.parse(await cli('resume-claim', goalId, claims.planDigest, String(plan.scopeEpoch),
    predecessor, ready.digest, String(ready.projection.expectedGeneration), 'reissue-resume'));
  assert.notEqual(resumed.requestId, predecessor);
  assert.partialDeepStrictEqual(resumed, { status: 'resumed', admitted: true, logicalRunId, predecessorRequestId: predecessor,
    claim: { approvalId } });
  assert.deepEqual(await snapshot(), baseline);
  t.diagnostic(JSON.stringify({ proofDigest: receipt.proofDigest, successors: receipt.successors,
    grantSnapshotDigest: plan.grantSnapshotDigest, approvalId, status: resumed.status, admitted: resumed.admitted,
    logicalRunId, predecessorRequestId: predecessor, successorRequestId: resumed.requestId,
    rootsPreserved: fixture.rootIds, plannerCallsDelta: 0, criticCallsDelta: 0 }));
}
